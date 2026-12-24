module Clpaste
  # Sign-in: HTTP basic auth, the OIDC web flow and the CLI token handshake.
  class Server
    def self.basic_enabled? : Bool
      !Superconf.admin_password.empty?
    end

    # `Authorization: Basic …` with the configured admin credentials grants an
    # admin identity on any route (browser, curl, CLI token-less use).
    private def basic_identity(auth : String?, ip : String) : Identity?
      return unless auth && auth.starts_with?("Basic ") && self.class.basic_enabled?
      failures = "basic #{Net.client_key(ip)}"
      limit = Superconf.rate_limit
      return if limit > 0 && count_attempt(failures, add: 0) >= limit # not even the right password, or guessing could go on
      user, _, pw = Base64.decode_string(auth[6..].strip).partition(':')
      ok = Crypto.constant_equal?(user, Superconf.admin_user) & Crypto.constant_equal?(pw, Superconf.admin_password)
      return Identity.new(Config.local_admin, user, true, false) if ok
      n = count_attempt(failures)
      Log.warn { "wrong basic-auth credentials from #{ip}#{n == limit ? "; ignoring any for a minute" : ""}" }
      nil
    rescue Base64::Error
      nil
    end

    # What to do with a guest request that needs a login: basic-auth
    # challenge for admin pages (or whenever OIDC is absent), else OIDC.
    private def unauthenticated(req : Req)
      if self.class.basic_enabled? && (req.path.starts_with?("/admin") || req.path == "/login" || !@oidc.configured?)
        req.response.headers["WWW-Authenticate"] = %(Basic realm="#{Superconf.site_name} admin", charset="UTF-8")
        hint = @oidc.configured? ? "Enter the admin credentials, or sign in with your organisation account via /login." : "Enter the admin credentials."
        message(req, "Sign in", hint, 401)
      elsif @oidc.configured?
        # The URL of a form post cannot be opened afterwards: go to its page.
        target = req.request.method == "GET" ? req.request.resource : req.path[/\A\/pastes\/[^\/]+/]? || "/"
        redirect(req, "/login?next=#{URI.encode_www_form(target)}")
      else
        message(req, "No sign-in method", "Neither OIDC nor an admin password is configured on this server.", 503, "danger")
      end
    end

    # ---- auth ---------------------------------------------------------------

    private def login(req : Req)
      if req.identity
        return redirect(req, safe_next(req.query("next")))
      end
      if !@oidc.configured? || req.query("basic")
        return unauthenticated(req)
      end
      # The callback arrives on base_url's host: start there, so the login
      # cookie is set where it will be read. Once only: behind a proxy that
      # rewrites Host the two never match.
      if (base = Config.base_url) && !req.query("canonical") &&
         (own = Net.request_base_url(req.request, @trusted)) && origin_key(own) != origin_key(base)
        return redirect(req, "#{base}/login?canonical=1&next=#{URI.encode_www_form(safe_next(req.query("next")))}")
      end
      # Kept when already there, so logins in several tabs do not clash.
      browser = req.request.cookies[LOGIN_COOKIE]?.try(&.value).presence || Crypto.token(16)
      state = Crypto.token(16)
      nonce = Crypto.token(16)
      verifier = Crypto.token(32)
      redirect_uri = req.url!("/auth/callback")
      authorize_url = begin
        @oidc.authorize_url(state, nonce, redirect_uri, verifier)
      rescue e
        Log.warn(exception: e) { "OIDC discovery failed" }
        return message(req, "Sign-in unavailable", "The identity provider could not be reached. Please try again later.", 502, "danger")
      end
      @state_lock.synchronize do
        prune_tracked if @pending.size >= MAX_TRACKED
        @pending.shift if @pending.size >= MAX_TRACKED # still full: evict the oldest
        @pending[state] = Pending.new(browser, nonce, verifier, safe_next(req.query("next")), redirect_uri, Time.utc)
      end
      req.response.cookies << HTTP::Cookie.new(LOGIN_COOKIE, browser, path: "/", http_only: true, secure: req.https?,
        samesite: HTTP::Cookie::SameSite::Lax, max_age: PENDING_TTL)
      redirect(req, authorize_url)
    end

    private def callback(req : Req)
      state = req.query("state").to_s
      code = req.query("code").to_s
      pending = @state_lock.synchronize { @pending.delete(state) }
      pending = nil if pending && pending.created_at < Time.utc - PENDING_TTL
      browser = req.request.cookies[LOGIN_COOKIE]?.try(&.value).to_s
      pending = nil if pending && !Crypto.constant_equal?(browser, pending.browser)
      if pending.nil? || code.empty?
        return message(req, "Login failed", req.query("error_description") || "Invalid or expired login state. Please try again.", 400, "danger")
      end
      user = begin
        @oidc.exchange(code, pending.nonce, pending.redirect_uri, pending.verifier)
      rescue e
        Log.warn(exception: e) { "OIDC exchange failed" }
        return message(req, "Login failed", e.message.to_s, 502, "danger")
      end
      admin = Config.admin?(user.email, user.claims)
      s = @repo.create_session("web", user.email, user.name, admin, Superconf.session_ttl, req.ua.to_s[0, 60])
      req.response.cookies << HTTP::Cookie.new(COOKIE, s.id, path: "/", http_only: true, secure: req.https?,
        samesite: HTTP::Cookie::SameSite::Lax, expires: s.expires_at)
      Log.info { "login #{user.email}#{admin ? " (admin)" : ""} from #{req.ip}" }
      redirect(req, pending.next)
    end

    private def logout(req : Req)
      if s = req.session
        @repo.delete_session(s.id)
      end
      req.response.cookies << HTTP::Cookie.new(COOKIE, "", path: "/", http_only: true, expires: Time.unix(0))
      redirect(req, "/")
    end

    # ---- CLI login handshake ------------------------------------------------

    # GET shows a consent page; only its POST (same-origin, see
    # check_origin!) mints the code. Without that step any link a signed-in
    # user clicks could issue a CLI token bound to the link author's
    # verifier.
    private def cli_auth(req : Req)
      identity = req.identity || return redirect(req, "/login?next=#{URI.encode_www_form(req.request.resource)}")
      if req.request.method == "POST"
        fields, _ = parse_form(req, SMALL_BODY)
        challenge = fields["challenge"]?.to_s
        state = fields["state"]?.to_s
        port = fields["port"]?.to_s.to_i? || 0
      else
        challenge = req.query("challenge").to_s
        state = req.query("state").to_s
        port = req.query("port").to_s.to_i? || 0
      end
      if challenge.size < 32 || state.empty?
        return message(req, "Bad request", "Missing CLI login parameters.", 400, "danger")
      end
      unless req.request.method == "POST"
        # The action carries the query too: should the session lapse before
        # the POST, the re-login returns here instead of to a bare /cli/auth.
        return render(req, "cli_consent.html", {"title" => "CLI login", "challenge" => challenge, "state" => state, "port" => port, "action" => req.request.resource})
      end
      code = Crypto.token(24)
      @state_lock.synchronize do
        prune_tracked if @cli_codes.size >= MAX_TRACKED
        raise Service::Error.new("rate_limited", "Too many pending CLI logins; try again in a few minutes") if @cli_codes.size >= MAX_TRACKED
        @cli_codes[code] = CliCode.new(challenge, identity.email, identity.name, identity.admin?, Time.utc)
      end
      if port > 0
        redirect(req, "http://127.0.0.1:#{port}/callback?code=#{code}&state=#{URI.encode_www_form(state)}")
      else
        render(req, "cli_code.html", {"title" => "CLI login", "code" => code})
      end
    end

    private def cli_token(req : Req)
      body = begin
        JSON.parse(req.request.body.try { |io| CappedIO.new(io, SMALL_BODY).gets_to_end } || "{}")
      rescue JSON::ParseException
        return json_error(req.ctx, "invalid", "Malformed JSON body")
      end
      return json_error(req.ctx, "invalid", "Malformed JSON body") unless body.as_h?
      code = body["code"]?.try(&.as_s?).to_s
      verifier = body["verifier"]?.try(&.as_s?).to_s
      label = body["label"]?.try(&.as_s?).to_s[0, 60]
      entry = @state_lock.synchronize { @cli_codes.delete(code) }
      if entry.nil? || Time.utc - entry.created_at > 5.minutes || !Crypto.constant_equal?(Crypto.sha256_b64url(verifier), entry.challenge)
        return json_error(req.ctx, "forbidden", "Invalid or expired login code")
      end
      s = @repo.create_session("token", entry.email, entry.name, entry.admin, Superconf.token_ttl, label)
      Log.info { "cli token issued to #{entry.email} (#{label})" }
      json(req.ctx, {"token" => s.id, "email" => s.email, "name" => s.name, "admin" => s.admin?, "expires_at" => s.expires_at.to_rfc3339})
    end
  end
end
