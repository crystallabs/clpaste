require "http/server"
require "http/formdata"
require "mime/multipart"
require "json"
require "uri"

module Clpaste
  class Server
    Log = ::Log.for("clpaste.http")

    COOKIE = "clpaste_session"

    # Creator recorded for pastes made without signing in (unprotected mode).
    GUEST = Identity.new("guest", "Guest", false, false)

    # Ties a pending OIDC login to the browser that started it: one cookie
    # per login, with its state appended to the name.
    LOGIN_COOKIE = "clpaste_login_"

    record Pending, nonce : String, verifier : String, next : String, redirect_uri : String, created_at : Time
    record CliCode, challenge : String, email : String, name : String, admin : Bool, created_at : Time

    # Per-request bundle.
    class Req
      getter ctx : HTTP::Server::Context
      getter ip : String
      getter identity : Identity?
      getter session : Session?
      getter? cli : Bool
      getter ua : String?
      # "scheme://host" this request was addressed to, or nil when unknown.
      getter base_url : String?
      # Per-request CSP nonce: inline <script> tags carry it (see layout.html).
      getter nonce : String

      def initialize(@ctx, @ip, @identity, @session, @cli, @ua, @base_url)
        @nonce = Crypto.token(16)
      end

      # Absolute URL when the host is known, otherwise just the path.
      def url(path : String) : String
        "#{@base_url}#{path}"
      end

      # Absolute URL, or raise when the host cannot be determined.
      def url!(path : String) : String
        @base_url || raise Service::Error.new("bad_request", "Cannot determine this site's URL: request has no Host header (set base_url)")
        url(path)
      end

      def https? : Bool
        @base_url.to_s.starts_with?("https://")
      end

      def request
        @ctx.request
      end

      def response
        @ctx.response
      end

      def path
        @ctx.request.path
      end

      def query(k : String) : String?
        @ctx.request.query_params[k]?
      end

      def channel : String
        @cli ? "cli" : "web"
      end

      def service_request(pin : String? = nil, password : String? = nil) : Service::Request
        Service::Request.new(Access::Ctx.new(@identity, @ip, @cli, pin.presence, password.presence), channel, @ua)
      end
    end

    # Ceiling for each of the in-memory maps below: the sweeper prunes them
    # periodically, but a burst of unauthenticated requests must not grow
    # them without bound in between.
    MAX_TRACKED = 10_000

    # How long a pending OIDC login state stays valid.
    PENDING_TTL = 10.minutes

    @pending = {} of String => Pending
    @cli_codes = {} of String => CliCode
    @rate = {} of String => {Int32, Time}
    @state_lock = Mutex.new

    def initialize(@svc : Service, @views : Views, @oidc : OIDC, @repo : Repo)
      @trusted = Config.list(Superconf.trusted_proxies)
    end

    # Binds and returns the HTTP server without blocking (used by specs).
    def bind(host : String = Superconf.bind, port : Int32 = Superconf.port) : HTTP::Server
      server = HTTP::Server.new([HTTP::ErrorHandler.new(verbose: false)]) { |ctx| dispatch(ctx) }
      addr = server.bind_tcp(host, port)
      Log.info { "listening on http://#{addr} (public URL #{Config.base_url || "from request Host header"})" }
      server
    end

    def run
      server = bind
      check_oidc
      spawn sweeper
      # Explicit, since PID 1 (in a container) gets no default handlers.
      {Signal::INT, Signal::TERM}.each &.trap { server.close unless server.closed? }
      server.listen
      Log.info { "shutting down" }
      @repo.close
    end

    # Fetches the provider's discovery document once at startup so a wrong
    # issuer shows up in the log right away rather than on the first login.
    # A provider that is merely down is retried on each login.
    private def check_oidc
      return unless @oidc.configured?
      disc = @oidc.discovery
      Log.info { "OIDC provider #{disc.issuer}" }
    rescue e
      Log.warn { "OIDC discovery for #{@oidc.issuer} failed (#{e.message}); will retry on the first login" }
    end

    private def sweeper
      loop do
        begin
          @svc.sweep
          @state_lock.synchronize do
            prune_tracked
            @rate.reject! { |_, entry| entry[1] < Time.utc - 10.minutes }
          end
        rescue e
          Log.error(exception: e) { "sweep failed" }
        end
        sleep Superconf.sweep_interval
      end
    end

    # ---- dispatch -----------------------------------------------------------

    private def dispatch(ctx : HTTP::Server::Context)
      req = build_req(ctx)
      begin
        route(req)
      rescue e : Service::Error
        Log.warn { "#{ctx.request.method} #{ctx.request.path}: #{e.code}: #{e.message}" }
        if ctx.request.path.starts_with?("/api/") || ctx.request.path.starts_with?("/cli/token")
          json_error(ctx, e.code, e.message.to_s)
        elsif e.code == "need_login"
          unauthenticated(req)
        else
          status = API_STATUS[e.code]? || 400
          message(req, status == 429 ? "Slow down" : "Error", e.message.to_s, status, status == 429 ? "warning" : "danger")
        end
      end
    rescue e : CappedIO::Broken
      Log.debug { "#{ctx.request.method} #{ctx.request.path}: could not read the body: #{e.message}" }
      ctx.response.status_code = 400
    rescue e : HTTP::Server::ClientError
      raise e # the client went away; the HTTP server handles it
    rescue e
      Log.error(exception: e) { "#{ctx.request.method} #{ctx.request.path}" }
      ctx.response.status_code = 500
      ctx.response.content_type = "text/plain"
      ctx.response.print "internal error"
    end

    private def build_req(ctx) : Req
      r = ctx.request
      ip = Net.client_ip(r, @trusted)
      cli = r.headers.has_key?(Superconf.cli_header)
      session = nil
      if (auth = r.headers["Authorization"]?) && auth.starts_with?("Bearer ")
        session = @repo.find_session(auth[7..].strip)
        session = nil if session && !session.token?
        cli = true if session
      elsif c = r.cookies[COOKIE]?
        session = @repo.find_session(c.value)
        session = nil if session && session.token?
      end
      identity = session.try { |sess| Identity.new(sess.email, sess.name, sess.admin? && Config.still_admin?(sess.email), sess.token?) }
      identity ||= basic_identity(r.headers["Authorization"]?, ip)
      Req.new(ctx, ip, identity, session, cli, r.headers["User-Agent"]?.try(&.scrub), Config.base_url || Net.request_base_url(r, @trusted))
    end

    private def route(req : Req)
      m = req.request.method
      check_origin!(req) unless m == "GET" || m == "HEAD"
      p = req.path.split('/').reject(&.empty?)
      # Tuple#=== matches element-wise (String === "x"), unlike Array.
      case {m, p.size, p[0]?, p[1]?, p[2]?, p[3]?}
      when {"GET", 0, nil, nil, nil, nil}                                                                    then home(req)
      when {"GET", 1, "healthz", nil, nil, nil}                                                              then text(req.ctx, "ok clpaste #{VERSION} #{GIT_SHA}")
      when {"HEAD", 1, "healthz", nil, nil, nil}                                                             then req.response.content_type = "text/plain; charset=utf-8"
      when {"GET", 2, "static", String, nil, nil}                                                            then static(req, p[1])
      when {"GET", 1, "login", nil, nil, nil}                                                                then login(req)
      when {"GET", 2, "auth", "callback", nil, nil}                                                          then callback(req)
      when {"POST", 1, "logout", nil, nil, nil}                                                              then logout(req)
      when {"GET", 1, "open", nil, nil, nil}                                                                 then find_paste(req)
      when {"GET", 1, "view", nil, nil, nil}                                                                 then view_by_id(req)
      when {"POST", 1, "paste", nil, nil, nil}                                                               then create_web(req)
      when {"GET", 2, "p", String, nil, nil}                                                                 then view_web(req, p[1])
      when {"POST", 2, "p", String, nil, nil}                                                                then view_web_post(req, p[1])
      when {"GET", 4, "p", String, "f", String}                                                              then attachment(req, p[1], p[3])
      when {"GET", 1, "pastes", nil, nil, nil}                                                               then list(req)
      when {"GET", 2, "pastes", String, nil, nil}                                                            then detail(req, p[1])
      when {"GET", 3, "pastes", String, "view", nil}, {"POST", 3, "pastes", String, "view", nil}             then view_uncounted(req, p[1], admin: false)
      when {"GET", 3, "pastes", String, "admin-view", nil}, {"POST", 3, "pastes", String, "admin-view", nil} then view_uncounted(req, p[1], admin: true)
      when {"POST", 3, "pastes", String, "expire", nil}                                                      then expire(req, p[1])
      when {"POST", 3, "pastes", String, "delete", nil}                                                      then delete_paste(req, p[1])
        # Legacy/admin entry point: same list; guest hits get the basic-auth challenge.
      when {"GET", 1, "admin", nil, nil, nil}                                        then (require_user(req); redirect(req, "/pastes"))
      when {"GET", 2, "admin", String, nil, nil}                                     then (require_user(req); redirect(req, "/pastes/#{p[1]}"))
      when {"GET", 2, "cli", "auth", nil, nil}, {"POST", 2, "cli", "auth", nil, nil} then cli_auth(req)
      when {"POST", 2, "cli", "token", nil, nil}                                     then cli_token(req)
      when {"POST", 2, "api", "pastes", nil, nil}                                    then api_create(req)
      when {"GET", 3, "api", "pastes", String, nil}                                  then api_get(req, p[2])
      when {"GET", 2, "api", "whoami", nil, nil}                                     then api_whoami(req)
      when {"DELETE", 2, "api", "token", nil, nil}                                   then api_logout(req)
      else
        if req.path.starts_with?("/api/")
          json_error(req.ctx, "not_found", "No such endpoint")
        else
          message(req, "Not found", "No such page.", 404)
        end
      end
    end

    # ---- rendering helpers --------------------------------------------------

    private def base_vars(req : Req?) : Hash(String, Crinja::Value)
      user = req.try(&.identity).try { |i| {"email" => i.email, "name" => i.name, "admin" => i.admin?} }
      Crinja.variables({
        "site_name"    => Superconf.site_name,
        "color_mode"   => Superconf.color_mode,
        "version"      => VERSION,
        "git_sha"      => GIT_SHA,
        "show_meta"    => Superconf.show_meta,
        "show_version" => Superconf.show_version,
        "id_digits"    => Superconf.id_digits,
        "user"         => user,
        "oidc"         => @oidc.configured?,
        "unprotected"  => unprotected?,
        "team"         => !Config.plain_users?,
        "email_domain" => Config.default_email_domain,
        "nonce"        => req.try(&.nonce),
      })
    end

    private def write_html(req : Req, body : String, status : Int32)
      response = req.response
      response.status_code = status
      if csp = Superconf.csp.presence
        response.headers["Content-Security-Policy"] = csp.gsub("{nonce}", req.nonce)
      end
      response.content_type = "text/html; charset=utf-8"
      response.headers["Cache-Control"] = "no-store"
      response.headers["X-Content-Type-Options"] = "nosniff"
      response.headers["X-Frame-Options"] = "DENY"
      # Paste URLs are the secret: a link inside a paste must not carry
      # the page's URL to wherever the viewer clicks through to. Not
      # "no-referrer": that makes browsers send "Origin: null" with our own
      # forms, which check_origin! has to reject.
      response.headers["Referrer-Policy"] = "same-origin"
      response.print body
    end

    private def render(req : Req, name : String, vars, status = 200)
      all = base_vars(req)
      Crinja.variables(vars).each { |k, v| all[k] = v }
      write_html(req, @views.render(name, all), status)
    end

    private def message(req : Req, heading : String, msg : String, status = 200, kind = "warning", home = true)
      render(req, "message.html", {"heading" => heading, "message" => msg, "kind" => kind, "home" => home}, status)
    end

    private def text(ctx, body : String, status = 200)
      ctx.response.status_code = status
      ctx.response.content_type = "text/plain; charset=utf-8"
      ctx.response.print body
    end

    private def json(ctx, obj, status = 200)
      ctx.response.status_code = status
      ctx.response.content_type = "application/json"
      ctx.response.headers["Cache-Control"] = "no-store"
      ctx.response.print obj.to_json
    end

    API_STATUS = {
      "not_found" => 404, "expired" => 410, "gone" => 410,
      "need_login" => 401, "not_allowed" => 403, "ip_blocked" => 403, "cli_only" => 403,
      "need_pin" => 428, "need_password" => 428, "bad_pin" => 403, "bad_password" => 403,
      "invalid" => 400, "rate_limited" => 429, "forbidden" => 403, "internal" => 500,
    }

    private def json_error(ctx, code : String, msg : String)
      json(ctx, {"error" => code, "message" => msg}, API_STATUS[code]? || 400)
    end

    private def redirect(req : Req, to : String, status = 302)
      req.response.status_code = status
      req.response.headers["Location"] = to
    end

    # Browsers declare the requesting page's origin on cross-site POSTs.
    # Session cookies are SameSite=Lax already, but basic-auth credentials
    # get attached to cross-site requests too — reject those. Non-browser
    # clients (CLI, curl) send no Origin header and pass through.
    private def check_origin!(req : Req)
      origin = req.request.headers["Origin"]?.presence || return
      okey = origin_key(origin)
      own = {req.base_url, Net.request_base_url(req.request, @trusted)}
      return if okey && own.any? { |base| base && origin_key(base) == okey }
      raise Service::Error.new("forbidden", "Cross-site request rejected")
    end

    # host[:port] for origin comparison; default ports (80/443, or none
    # given) are normalised away so a deployment where the derived scheme
    # differs from the browser's (untrusted TLS proxy) still matches.
    private def origin_key(url : String) : String?
      uri = URI.parse(url)
      host = uri.host.presence.try(&.downcase) || return
      port = uri.port
      port = nil if port == 80 || port == 443
      port ? "#{host}:#{port}" : host
    rescue URI::Error
      nil
    end

    # Only a path on this site. Browsers read a backslash as a slash and
    # drop tabs and newlines, so "/\\host" would go to another site too.
    private def safe_next(s : String?) : String
      s = s.to_s.scrub
      s =~ /\A\/(?![\/\\])[^\x00-\x20\x7f\\]*\z/ ? s : "/"
    end

    private def require_login(req : Req) : Identity
      req.identity || raise Service::Error.new("need_login", "Login required")
    end

    private def require_admin(req : Req) : Identity
      id = require_login(req)
      raise Service::Error.new("forbidden", "Admin rights required") unless id.admin?
      id
    end

    # Unprotected mode: guests may create public pastes, there is no "team",
    # and the paste list / details / manual expiry are admin-only.
    private def unprotected? : Bool
      Superconf.unprotected
    end

    # Who may use the team pages: any signed-in user normally, admins only
    # when signed-in non-admins are plain users (see Config.plain_users?).
    private def require_user(req : Req) : Identity
      Config.plain_users? ? require_admin(req) : require_login(req)
    end

    # Who may create a paste; nil means "must sign in first".
    private def creator_for(req : Req) : Identity?
      req.identity || (unprotected? ? GUEST : nil)
    end

    # May this identity set the team options? Formal admins always;
    # when there is no admin/user split (no admin_domains, not unprotected)
    # every signed-in user counts.
    private def team_capable?(identity : Identity?) : Bool
      return false unless identity
      identity.admin? || !Config.plain_users?
    end

    # Whatever the form or API client sent: the team options require admin
    # (team) status, and in unprotected mode every paste is also public.
    private def restrict_fields!(req : Req, fields : Hash(String, String))
      unless team_capable?(req.identity)
        fields["team_meta"] = "false"
        # The Permissions card is hidden for these users: keep the defaults.
        FORM_CHECKBOXES.each do |key, val|
          fields[key] = val.to_s if key.starts_with?("author_") || key.starts_with?("admin_")
        end
      end
      # Emails are left for input_from to refuse.
      fields["visibility"] = "guests" if unprotected?
    end

    # Drops handshake entries older than their useful life. Call with
    # @state_lock held.
    private def prune_tracked(cutoff = Time.utc - PENDING_TTL)
      @pending.reject! { |_, pending| pending.created_at < cutoff }
      @cli_codes.reject! { |_, entry| entry.created_at < cutoff }
    end

    private def rate_check!(req : Req)
      return if req.identity.try(&.admin?) # admins are exempt
      limit = Superconf.rate_limit
      return if limit <= 0
      if count_attempt(Net.client_key(req.ip)) > limit
        raise Service::Error.new("rate_limited", "Too many attempts; try again in a minute")
      end
    end

    # Attempts under *key* in its current one-minute window, *add* included.
    private def count_attempt(key : String, add = 1) : Int32
      @state_lock.synchronize do
        now = Time.utc
        count, start = @rate[key]? || {0, now}
        count, start = 0, now if now - start > 1.minute
        return count if add == 0
        if @rate.size >= MAX_TRACKED
          @rate.reject! { |_, entry| entry[1] < now - 1.minute }
          @rate.shift if @rate.size >= MAX_TRACKED # still full: evict the oldest
        end
        count += add
        @rate[key] = {count, start}
        count
      end
    end

    private def fmt_time(t : Time?) : String
      t ? t.to_s("%Y-%m-%d %H:%M UTC") : "never"
    end

    # With seconds; used where precision matters (detail settings table).
    private def fmt_time_s(t : Time?) : String
      t ? t.to_s("%Y-%m-%d %H:%M:%S UTC") : "never"
    end

    # ---- static / home ------------------------------------------------------

    private def static(req : Req, name : String)
      if s = @views.static(name)
        req.response.content_type = s[1]
        req.response.headers["Cache-Control"] = "public, max-age=3600"
        req.response.headers["Vary"] = "Accept-Encoding"
        if gzip?(req) && (packed = @views.gzipped(name, s[0]))
          req.response.headers["Content-Encoding"] = "gzip"
          req.response.write packed
        else
          req.response.print s[0]
        end
      else
        message(req, "Not found", "No such file.", 404)
      end
    end

    private def gzip?(req : Req) : Bool
      req.request.headers["Accept-Encoding"]?.to_s.scrub.downcase.split(',').any?(/\A\s*gzip\s*(;\s*q=(?!0(\.0*)?\s*\z).*)?\z/)
    end

    private def home(req : Req)
      if req.identity || unprotected?
        render(req, "index.html", form_vars(default_form(team_capable?(req.identity))))
      elsif @oidc.configured?
        render(req, "login.html", {"title" => "Sign in", "basic" => self.class.basic_enabled?})
      else
        # Default (protected) mode without OIDC: straight to the basic-auth prompt.
        unauthenticated(req)
      end
    end
  end
end

require "./server/auth"
require "./server/create"
require "./server/view"
require "./server/manage"
require "./server/api"
