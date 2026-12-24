require "option_parser"
require "http/client"
require "http/server"
require "json"
require "socket"

module Clpaste
  # gcloud-style client: `clpaste login` once, then `clpaste put` / `clpaste get`.
  class CLI
    class Fail < Exception; end

    CLIENT_COMMANDS = %w[login logout whoami put get]

    record Creds, server : String, token : String, email : String do
      include JSON::Serializable
    end

    def initialize(@args : Array(String))
    end

    def self.usage : String
      <<-TXT
        clpaste #{VERSION} — encrypted paste service

        Usage: clpaste <command> [options]

        Server:
          serve                      Run the web/API server (generates a master key on first run, unless given one)
          keygen                     Print a fresh random master key
          config                     Dump effective configuration

        Client:
          login [--server URL] [--no-browser]
                                     Sign in via the server's OIDC app (browser), store a CLI token
          logout                     Revoke the stored token
          whoami                     Show who you are logged in as
          put [FILE...] [options]    Create a paste; text is read from stdin unless --text is given
          get ID [options]           View a paste; prints text, saves attachments

        Run `clpaste <command> --help` for command options.
        TXT
    end

    # Usage plus the full server option table.
    def self.full_help : String
      usage + "\n" + options_help
    end

    # Every server option as flag / env var / description. Options come from
    # superconf: each is also a config-file key (see `clpaste config`).
    def self.options_help : String
      String.build do |io|
        io << "Server options (flags for `clpaste serve`; also environment variables, or keys in "
        io << Superconf.default_config_path << " / --config FILE):\n"
        io << "  --config FILE            Load a YAML/JSON config file\n"
        io << "  --dump-config [FORMAT]   Print the effective configuration (yaml|json|env|pretty|report) and exit\n\n"
        rows = [] of {String, String, String}
        Superconf.each do |opt|
          flag = opt.bool? ? "#{opt.cli} / --no-#{opt.cli[2..]}" : "#{opt.cli} VALUE"
          rows << {flag, Superconf.env_name(opt), "#{opt.description} [default: #{opt.default_string.presence || "empty"}]"}
        end
        w = rows.max_of(&.[0].size)
        e = rows.max_of(&.[1].size)
        rows.sort_by(&.[1]).each { |row| io << "  " << row[0].ljust(w) << "  " << row[1].ljust(e) << "  " << row[2] << "\n" }
      end
    end

    def run
      cmd = @args.shift?
      if cmd.in?("serve", "keygen", "config") && @args.any?(&.in?("-h", "--help"))
        puts "Usage: clpaste #{cmd} [options]\n\n" + self.class.options_help
        return
      end
      if cmd.in?("serve", "keygen", "config") && !@args.empty?
        STDERR.puts "error: unknown argument: #{@args.first} (see `clpaste #{cmd} --help`)"
        exit 2
      end
      case cmd
      when "serve"  then serve
      when "keygen" then puts Crypto.generate_master_key
      when "config" then config
      when "login"  then login
      when "logout" then logout
      when "whoami" then whoami
      when "put"    then put
      when "get"    then get
      when nil, "help", "--help", "-h"
        puts self.class.full_help
      else
        STDERR.puts "unknown command: #{cmd}\n\n#{self.class.usage}"
        exit 2
      end
    rescue e : Superconf::Error
      STDERR.puts "configuration error: #{e.message}"
      exit 2
    rescue e : OptionParser::Exception
      STDERR.puts "error: #{e.message} (see `clpaste #{cmd} --help`)"
      exit 2
    rescue e : IO::Error
      raise e if e.message.to_s.includes?("Broken pipe") # see Clpaste.main
      STDERR.puts "error: #{e.message}"
      exit 1
    rescue e : Fail | OpenSSL::Error
      STDERR.puts "error: #{e.message}"
      exit 1
    end

    # Options whose values `clpaste config` masks.
    SECRET_KEYS = %w[master_key admin_password oidc.client_secret pg.password pg.superuser_password]

    # Superconf's pretty dump (key, value, source) with secrets masked:
    # the command exists to check a deployment, and its output tends to end
    # up in tickets and chat.
    private def config
      rows = [] of {String, String, String}
      Superconf.each do |opt|
        next if opt.alias_target
        value = opt.stringify
        origin = opt.origin # quotes the value again for env/flag sources
        if SECRET_KEYS.includes?(opt.key) && !value.empty?
          origin = origin.gsub(value, "…")
          value = "(set, #{value.size} chars)"
        elsif opt.key == "db_url" && !value.empty?
          masked = Database.masked(value)
          origin = origin.gsub(value, masked)
          value = masked
        end
        rows << {opt.key, value, origin}
      end
      kw = {rows.max_of(&.[0].size), "OPTION".size}.max
      vw = {rows.max_of(&.[1].size), "VALUE".size}.max
      puts "#{"OPTION".ljust(kw)}  #{"VALUE".ljust(vw)}  SOURCE"
      puts "#{"-" * kw}  #{"-" * vw}  ------"
      rows.each { |key, value, origin| puts "#{key.ljust(kw)}  #{value.ljust(vw)}  #{origin}" }
    end

    # ---- server ---------------------------------------------------------------

    private def serve
      level = ::Log::Severity.parse?(Superconf.log_level) || raise Fail.new("invalid log_level: #{Superconf.log_level}")
      ::Log.setup(level, ::Log::IOBackend.new(STDERR))
      master = begin
        load_master_key
      rescue e : Crypto::Error
        raise Fail.new(e.message)
      end
      repo = open_repo
      svc = Service.new(repo, master)
      views = Views.new(Superconf.theme_dir)
      oidc = OIDC.new(Superconf.oidc_issuer, Superconf.oidc_client_id, Superconf.oidc_client_secret,
        Superconf.oidc_scopes, Superconf.oidc_auth_method)
      if !oidc.configured? && Superconf.admin_password.empty?
        Superconf.admin_password = Crypto.token(12)
        STDERR.puts "OIDC not configured — ad-hoc mode. Admin basic-auth credentials for this run:\n  user: #{Superconf.admin_user}\n  password: #{Superconf.admin_password}\n(set CLPASTE_ADMIN_PASSWORD to make it permanent)"
      elsif !oidc.configured?
        STDERR.puts "OIDC not configured; only the basic-auth admin (#{Superconf.admin_user}) can sign in"
      end
      Server.new(svc, views, oidc, repo).run
    end

    private def open_repo : Repo
      url = Database.url
      STDERR.puts "database: #{Database.masked(url)}"
      if !url.starts_with?("postgres") && Database.pg_configured?
        STDERR.puts "note: db_url (CLPASTE_DB_URL) is set, so the PostgreSQL settings (PG*, POSTGRES_*) are not used"
      end
      begin
        Database.ensure!(url)
        Repo.new(url)
      rescue e
        # The SQLite driver gives no reason when it cannot open the file.
        reason = Database.error_text(e).presence || "cannot open it; does its directory exist, and is it writable?"
        raise Fail.new("cannot use the database: #{reason}")
      end
    end

    # CLPASTE_MASTER_KEY wins; otherwise the key lives in key_file, generated on
    # first run so a bare `clpaste serve` just works.
    private def load_master_key : Bytes
      unless Superconf.master_key.empty?
        return Crypto.parse_key(Superconf.master_key)
      end
      path = Superconf.key_file
      if File.exists?(path)
        return Crypto.parse_key(File.read(path))
      end
      key = Crypto.generate_master_key
      File.write(path, key + "\n", perm: 0o600)
      STDERR.puts "generated master key in #{path} — back it up; without it every paste is unreadable"
      Crypto.parse_key(key)
    end

    # ---- credentials ----------------------------------------------------------

    private def creds_path : String
      p = Superconf.credentials_file
      return p unless p.empty?
      xdg = ENV["XDG_CONFIG_HOME"]?.presence
      base = xdg ? Path[xdg] : Path.home / ".config"
      (base / "clpaste" / "credentials.json").to_s
    end

    private def load_creds : Creds?
      return unless File.exists?(creds_path)
      Creds.from_json(File.read(creds_path))
    rescue
      nil
    end

    private def save_creds(c : Creds)
      Dir.mkdir_p(File.dirname(creds_path))
      File.chmod(creds_path, 0o600) if File.exists?(creds_path) # perm: below is for a new file only
      File.write(creds_path, c.to_pretty_json + "\n", perm: 0o600)
    end

    private def server_url : String
      s = Superconf.server.presence || load_creds.try(&.server) || Superconf.base_url.presence
      raise Fail.new("no server: pass --server URL (or run `clpaste login --server URL` first)") unless s
      raise Fail.new("the server URL must start with https:// or http://: #{s}") unless s.starts_with?(/https?:\/\//i)
      s.rstrip('/')
    end

    private def origin(url : String) : {String?, String?, Int32?}
      uri = URI.parse(url)
      scheme = uri.scheme.try(&.downcase)
      {scheme, uri.host.try(&.downcase), uri.port || URI.default_port(scheme.to_s)}
    end

    # Headers for a request to *server*. The saved token goes along only
    # when that is the server it came from.
    private def client_headers(server : String, auth : Bool = true) : HTTP::Headers
      h = HTTP::Headers{Superconf.cli_header => "clpaste/#{VERSION}", "Accept" => "application/json"}
      if auth && (c = load_creds) && origin(c.server) == origin(server)
        h["Authorization"] = "Bearer #{c.token}"
      end
      h
    end

    # Runs a request, turning connection trouble into a plain error. *hint*
    # is for a connection that breaks while the request is being sent.
    private def http(hint : String? = nil, & : -> HTTP::Client::Response) : HTTP::Client::Response
      yield
    rescue e : Socket::ConnectError | Socket::Addrinfo::Error
      raise Fail.new(e.message)
    rescue e : IO::Error | OpenSSL::Error
      reason = e.as?(IO::Error).try(&.os_error).try(&.message) || e.message
      raise Fail.new(hint ? "#{hint} (#{reason})" : reason)
    end

    # ---- login ----------------------------------------------------------------

    private def login
      no_browser = false
      OptionParser.parse(@args) do |parser|
        parser.banner = "Usage: clpaste login [--server URL] [--no-browser]"
        parser.on("--no-browser", "Print the URL instead of opening a browser; paste the code back") { no_browser = true }
        common_options parser
      end
      server = server_url
      verifier = Crypto.token(48)
      challenge = Crypto.sha256_b64url(verifier)
      state = Crypto.token(12)
      code = nil

      if no_browser
        url = "#{server}/cli/auth?port=0&state=#{state}&challenge=#{challenge}"
        STDERR.puts "Open this URL in a browser, sign in, authorize the client, then paste the code shown:\n\n  #{url}\n"
        STDERR.print "Code: "
        code = STDIN.gets.to_s.strip
      else
        ch = Channel(String).new
        srv = HTTP::Server.new do |ctx|
          q = ctx.request.query_params
          if ctx.request.path == "/callback" && q["state"]? == state && (c = q["code"]?)
            ctx.response.content_type = "text/html"
            ctx.response.print "<!doctype html><body style='font-family:sans-serif'><h3>clpaste: login complete</h3><p>You can close this window.</p></body>"
            ch.send(c)
          else
            ctx.response.status_code = 400
            ctx.response.print "bad request"
          end
        end
        addr = srv.bind_tcp("127.0.0.1", 0)
        spawn { srv.listen }
        url = "#{server}/cli/auth?port=#{addr.port}&state=#{state}&challenge=#{challenge}"
        STDERR.puts "Opening browser for sign-in. If it does not open, visit:\n\n  #{url}\n"
        spawn { open_browser(url) } # xdg-open may last as long as the browser
        select
        when c = ch.receive
          code = c
        when timeout(5.minutes)
          raise Fail.new("timed out waiting for browser sign-in")
        end
        srv.close
      end

      raise Fail.new("no code received") if code.to_s.empty?
      res = http do
        HTTP::Client.post("#{server}/cli/token", headers: client_headers(server, auth: false).merge!({"Content-Type" => "application/json"}),
          body: {"code" => code, "verifier" => verifier, "label" => "#{System.hostname}"}.to_json)
      end
      j = parse_json(res)
      raise Fail.new(j["message"]?.try(&.as_s?) || "login failed (#{res.status_code})") unless res.success?
      save_creds(Creds.new(server, j["token"].as_s, j["email"].as_s))
      STDERR.puts "Logged in as #{j["email"]} (token valid until #{j["expires_at"]}). Credentials saved to #{creds_path}."
    end

    private def open_browser(url : String)
      cmd = {% if flag?(:darwin) %} "open" {% else %} "xdg-open" {% end %}
      Process.run(cmd, [url], output: Process::Redirect::Close, error: Process::Redirect::Close)
    rescue
    end

    # Options every client command takes.
    private def common_options(parser : OptionParser)
      parser.on("--server URL", "Server to talk to (default: the one from `clpaste login`)") { |v| Superconf.server = v }
      parser.on("--credentials-file FILE", "Where the login is stored") { |v| Superconf.credentials_file = v }
      parser.on("--cli-header NAME", "Header marking CLI requests, if the server uses another") { |v| Superconf.cli_header = v }
      parser.on("--config FILE", "Load a YAML/JSON config file") { |v| Superconf.load_file v }
      parser.on("-h", "--help", "Help") { puts parser; exit }
    end

    # For the commands without options of their own.
    private def parse_no_args(name : String, description : String)
      OptionParser.parse(@args) do |parser|
        parser.banner = "Usage: clpaste #{name}\n#{description}"
        common_options parser
      end
      raise Fail.new("unexpected argument: #{@args.first}") unless @args.empty?
    end

    private def logout
      parse_no_args "logout", "Revoke the stored token and forget it."
      c = load_creds || raise Fail.new("not logged in")
      begin
        res = http { HTTP::Client.delete("#{c.server}/api/token", headers: client_headers(c.server)) }
        raise Fail.new("#{c.server} answered #{res.status_code}") unless res.success?
      rescue e : Fail
        STDERR.puts "warning: could not revoke the token on the server, it stays valid until it expires: #{e.message}"
      end
      File.delete(creds_path)
      STDERR.puts "Logged out."
    end

    private def whoami
      parse_no_args "whoami", "Show who you are logged in as."
      c = load_creds || raise Fail.new("not logged in (run `clpaste login`)")
      res = http { HTTP::Client.get("#{c.server}/api/whoami", headers: client_headers(c.server)) }
      j = parse_json(res)
      raise Fail.new("token rejected by #{c.server}: #{j["message"]?} — run `clpaste login` again") unless res.success?
      puts "#{j["email"]} (#{j["name"]})#{j["admin"]?.try(&.as_bool?) ? " [admin]" : ""} @ #{c.server}"
    end

    # ---- put ------------------------------------------------------------------

    private def put
      fields = {} of String => String
      files = [] of String
      as_json = false
      text_given = false
      fields["visibility"] = "guests"
      fields["pin_enabled"] = "true"
      fields["password_enabled"] = "false"
      OptionParser.parse(@args) do |parser|
        parser.banner = "Usage: clpaste put [FILE...] [options]\nText is read from stdin unless --text is given."
        parser.on("-t", "--text TEXT", "Paste text (instead of stdin)") { |v| fields["text"] = v; text_given = true }
        parser.on("--no-text", "Attach files only, don't read stdin") { fields["text"] = ""; text_given = true }
        parser.on("--title T", "Title") { |v| fields["title"] = v }
        parser.on("--guests", "Guest paste: no login needed to view (default)") { fields["visibility"] = "guests" }
        parser.on("--users", "Viewing requires a signed-in user") { fields["visibility"] = "users" }
        parser.on("--admins", "Viewing requires an admin") { fields["visibility"] = "admins" }
        parser.on("--public", "Alias for --guests") { fields["visibility"] = "guests" }
        parser.on("--private", "Alias for --users") { fields["visibility"] = "users" }
        parser.on("--emails LIST", "Users/Admins only: restrict to these emails, comma-separated (empty = unrestricted)") { |v| fields["emails"] = v }
        parser.on("--ips LIST", "Allowed IPs/CIDRs, space-separated (quote the list)") { |v| fields["ips"] = v }
        parser.on("--pin PIN", "PIN (4-8 digits; default: random 4-digit PIN)") { |v| fields["pin"] = v; fields["pin_enabled"] = "true" }
        parser.on("--no-pin", "Disable PIN") { fields["pin_enabled"] = "false" }
        parser.on("--password PW", "Password-protect (also hides content from admins)") { |v| fields["password"] = v; fields["password_enabled"] = "true" }
        parser.on("--views N", "Max views (0 = unlimited; server default: unlimited for private, 1 for public)") { |v| fields["max_views"] = v }
        parser.on("--ttl HOURS", "Expiry in hours (0 = never; default from server)") { |v| fields["ttl_hours"] = v }
        parser.on("--max-failures N", "Max view (PIN/password) failures before expiry (0 = no limit)") { |v| fields["max_failures"] = v }
        parser.on("--delete-after HOURS", "Delete the paste record (incl. audit log) this many hours after expiry (0 = at once; default: never)") { |v| fields["delete_after_hours"] = v }
        parser.on("--delete-on-retrieval", "Anchor deletion to views instead: each counted view restarts the timer (0 = delete when viewed)") { fields["delete_on_retrieval"] = "true" }
        parser.on("--cli-only", "Viewable only via CLI") { fields["cli_only"] = "true" }
        parser.on("--team-meta", "Users may see metadata & audit log (server default: off)") { fields["team_meta"] = "true" }
        parser.on("--no-team-meta", "Hide metadata & audit log from other users") { fields["team_meta"] = "false" }
        parser.on("--no-author-meta", "Author may not see metadata & audit log (default: may)") { fields["author_meta"] = "false" }
        parser.on("--no-author-view", "Author may not peek the content (default: may)") { fields["author_view"] = "false" }
        parser.on("--author-view", "Author may peek the content (the default)") { fields["author_view"] = "true" }
        parser.on("--no-author-manage", "Author may not expire/delete the paste (default: may)") { fields["author_manage"] = "false" }
        parser.on("--no-admin-meta", "Admins may not see metadata & audit log (default: may)") { fields["admin_meta"] = "false" }
        parser.on("--admin-view", "Admins may peek the content (default: not)") { fields["admin_view"] = "true" }
        parser.on("--no-admin-manage", "Admins may not expire/delete the paste (default: may)") { fields["admin_manage"] = "false" }
        parser.on("--log-ips", "Record viewer IPs in the audit log") { fields["log_ips"] = "true" }
        parser.on("--json", "Machine-readable output") { as_json = true }
        common_options parser
        parser.unknown_args { |before, after_dashes| files = before + after_dashes }
      end
      server = server_url
      unless text_given
        STDERR.puts "Reading text from stdin (Ctrl-D to finish)…" if STDIN.tty?
        fields["text"] = STDIN.gets_to_end
      end
      files.each { |path| raise Fail.new("no such file: #{path}") unless File.file?(path) }

      io = IO::Memory.new
      builder = HTTP::FormData::Builder.new(io)
      fields.each { |k, v| builder.field(k, v) }
      files.each do |path|
        File.open(path) do |file|
          builder.file("files", file, HTTP::FormData::FileMetadata.new(filename: File.basename(path)), HTTP::Headers{"Content-Type" => "application/octet-stream"})
        end
      end
      builder.finish
      headers = client_headers(server)
      headers["Content-Type"] = builder.content_type
      res = http("the server refused the upload, or the connection broke; not logged in, or too large?") do
        HTTP::Client.post("#{server}/api/pastes", headers: headers, body: io.to_slice)
      end
      j = parse_json(res)
      raise Fail.new("#{j["message"]?.try(&.as_s?) || "failed"} (#{res.status_code})#{res.status_code == 401 ? " — run `clpaste login`" : ""}") unless res.success?
      if as_json
        puts j.to_json
      else
        puts "URL:  #{j["url"]}"
        puts "ID:   #{j["id_fmt"]}"
        puts "PIN:  #{j["pin"]}" if j["pin"]?.try(&.as_s?)
        puts "Protection: #{j["flags"].as_a.join(", ")}"
        puts "Expires: #{j["expires_at"]?.try(&.as_s?) || "never"}"
      end
    end

    # ---- get ------------------------------------------------------------------

    private def get
      pin = nil
      password = nil
      out_dir = "."
      as_json = false
      force = false
      text_only = false
      OptionParser.parse(@args) do |parser|
        parser.banner = "Usage: clpaste get ID [options]\nText goes to stdout, status to stderr, attachments to files."
        parser.on("--pin PIN", "PIN (prompted if needed)") { |v| pin = v }
        parser.on("--password PW", "Password (prompted if needed)") { |v| password = v }
        parser.on("-o", "--out DIR", "Directory for attachments (default .)") { |v| out_dir = v }
        parser.on("-f", "--force", "Overwrite existing files (default: save under a free name)") { force = true }
        parser.on("--text-only", "Don't save attachments") { text_only = true }
        parser.on("--json", "Print the raw JSON response") { as_json = true }
        common_options parser
      end
      raw = @args.shift? || raise Fail.new("usage: clpaste get ID")
      id = Ids.normalize(raw) || raise Fail.new("not a valid paste ID: #{raw}")
      server = server_url
      save_files = !text_only && !as_json
      Dir.mkdir_p(out_dir) if save_files # while failing is still harmless

      # Ends on success or any other error; the server limits the attempts.
      j = loop do
        headers = client_headers(server)
        {pin, password}.each do |secret|
          raise Fail.new("PIN and password cannot contain control characters") if secret.to_s.each_char.any?(&.ascii_control?)
        end
        headers["X-Clpaste-Pin"] = pin.to_s unless pin.to_s.empty?
        headers["X-Clpaste-Password"] = password.to_s unless password.to_s.empty?
        res = http { HTTP::Client.get("#{server}/api/pastes/#{id}", headers: headers) }
        reply = parse_json(res)
        break reply if res.success?
        code = reply["error"]?.try(&.as_s?)
        case code
        when "need_pin", "bad_pin"
          STDERR.puts reply["message"] if code == "bad_pin"
          raise Fail.new("PIN required (use --pin)") unless STDIN.tty?
          STDERR.print "PIN: "
          pin = STDIN.gets.try(&.strip) || raise Fail.new("no PIN given")
        when "need_password", "bad_password"
          STDERR.puts reply["message"] if code == "bad_password"
          raise Fail.new("password required (use --password)") unless STDIN.tty?
          STDERR.print "Password: "
          password = STDIN.noecho { STDIN.gets }
          STDERR.puts
          raise Fail.new("no password given") unless password
        when "need_login"
          raise Fail.new("this paste requires login: run `clpaste login`")
        else
          raise Fail.new("#{reply["message"]?.try(&.as_s?) || "failed"} (#{code || res.status_code})")
        end
      end

      if as_json
        puts j.to_json
        return
      end
      title = j["title"]?.try(&.as_s?)
      creator = j["creator"]?.try(&.as_s?) # absent when the server hides paste metadata
      STDERR.puts "# paste #{j["id_fmt"]}#{creator ? " from #{creator}" : ""}#{title ? " — #{title}" : ""}"
      # Files first: printing may end early (`clpaste get ID | head`).
      files = j["files"].as_a
      if save_files && !files.empty?
        unless File::Info.writable?(out_dir)
          STDERR.puts "# cannot write to #{out_dir}, using a temporary directory"
          out_dir = File.tempname("clpaste")
          Dir.mkdir(out_dir, 0o700)
        end
        saved = [] of String
        files.each_with_index do |file, i|
          wanted = File.join(out_dir, File.basename(file["name"].as_s))
          # Never skip one: this view may have been the last. --force
          # replaces files from before, not ones saved a moment ago.
          taken = ->(candidate : String) do
            return false unless File.exists?(candidate)
            !force || Dir.exists?(candidate) || saved.any? { |mine| File.same?(mine, candidate) }
          end
          data = Base64.decode(file["data"].as_s)
          path = free_path(wanted, &taken)
          begin
            File.write(path, data)
          rescue e : File::Error # e.g. a name that is too long here
            STDERR.puts "# #{e.message}"
            wanted = File.join(out_dir, "attachment-#{i + 1}")
            path = free_path(wanted, &taken)
            File.write(path, data)
          end
          saved << path
          STDERR.puts "# saved #{path}#{path == wanted ? "" : " (#{wanted} is taken)"}"
        end
      end
      print j["text"].as_s
      STDERR.puts "# #{j["message"]}"
    end

    # *path* itself, or the first of name.1.ext, name.2.ext, … for which the
    # block (is it taken?) returns false.
    private def free_path(path : String, & : String -> Bool) : String
      ext = File.extname(path)
      stem = path.rchop(ext)
      candidate = path
      n = 0
      while yield candidate
        n += 1
        candidate = "#{stem}.#{n}#{ext}"
      end
      candidate
    end

    private def parse_json(res : HTTP::Client::Response) : JSON::Any
      json = JSON.parse(res.body) rescue nil
      return json if json && json.as_h?
      raise Fail.new("this does not look like a clpaste server: its reply is not the expected JSON") if res.success?
      JSON::Any.new({"error" => JSON::Any.new("http_#{res.status_code}"), "message" => JSON::Any.new(res.body[0, 200].scrub)})
    end
  end
end
