module Clpaste
  # The paste form: parsing, defaults, validation and the created page.
  class Server
    # The form's checkbox fields with their creation defaults — the one
    # source of truth. HTML sends nothing for an unchecked box, so
    # create_web fills the gaps with "false" (the form always shows these),
    # restrict_fields! restores the defaults for fields whose card was
    # hidden, and the API/CLI get the default when a field is absent.
    # team_meta is special: its default comes from configuration.
    FORM_CHECKBOXES = {
      "cli_only"            => false,
      "log_ips"             => false,
      "delete_on_retrieval" => false,
      "author_meta"         => true,
      "author_view"         => true,
      "author_manage"       => true,
      "admin_meta"          => true,
      "admin_view"          => false,
      "admin_manage"        => true,
    }

    # Checkbox value for Service::Input: absent (API/CLI) = the default.
    private def checkbox(f : Hash(String, String), key : String) : Bool
      f.has_key?(key) ? truthy?(f[key]) : FORM_CHECKBOXES[key]
    end

    private def default_form(team : Bool) : Hash(String, String | Bool)
      f = Hash(String, String | Bool){
        "title" => "", "text" => "", "visibility" => "guests", "emails" => "", "ips" => "",
        "pin" => Superconf.default_pin ? random_pin : "", "password" => "",
        "max_views" => default_max_views_str("guests"),
        "ttl_hours" => Superconf.default_ttl_hours > 0 ? Superconf.default_ttl_hours.to_s.sub(/\.0$/, "") : "",
        "max_failures" => Superconf.default_max_failures > 0 ? Superconf.default_max_failures.to_s : "",
        "delete_after_hours" => "72",
        "team_meta" => Superconf.default_team_meta && team,
      }
      FORM_CHECKBOXES.each { |key, val| f[key] = val }
      f
    end

    private def form_vars(f, error : String? = nil)
      {
        "title"             => "New paste",
        "f"                 => f,
        "error"             => error,
        "max_attachments"   => Superconf.max_attachments,
        "max_views_default" => {"private" => default_max_views_str("private"), "public" => default_max_views_str("public")},
        "max_size_mb"       => (Superconf.max_body_size / 1048576.0).round(1),
        "max_file_mb"       => (Superconf.max_attachment_size / 1048576.0).round(1),
      }
    end

    private def default_max_views(visibility : String) : Int32
      Meta.audience(visibility) == "guests" ? Superconf.default_max_views_public : Superconf.default_max_views_private
    end

    private def default_max_views_str(visibility : String) : String
      n = default_max_views(visibility)
      n > 0 ? n.to_s : ""
    end

    private def random_pin : String
      Random::Secure.rand(0..9999).to_s.rjust(4, '0')
    end

    # ---- create -------------------------------------------------------------

    private def truthy?(v : String?) : Bool
      {"on", "true", "1", "yes"}.includes?(v.to_s.downcase)
    end

    # Read-only IO wrapper that fails once more than `limit` bytes pass
    # through, bounding memory use for requests without a Content-Length.
    private class CappedIO < IO
      def initialize(@io : IO, @limit : Int64)
      end

      # The client went away while sending, or its body is garbled.
      class Broken < Exception; end

      def read(slice : Bytes) : Int32
        n = guard { @io.read(slice) }
        @limit -= n
        raise Service::Error.new("invalid", "Request too large") if @limit < 0
        n
      end

      # Lets the multipart parser scan whole buffers instead of single bytes.
      # What it consumes still goes through #read (via IO#skip).
      def peek : Bytes?
        guard { @io.peek }
      end

      private def guard(&)
        yield
      rescue e : IO::Error
        raise Broken.new(e.message, cause: e)
      end

      def write(slice : Bytes) : NoReturn
        raise IO::Error.new("CappedIO is read-only")
      end
    end

    MAX_UPLOAD_OVERHEAD = 1_048_576 # form fields and multipart framing

    # The checks an upload must pass before its body is read; returns the
    # creator, nil when signing in is needed. When it is refused, the body
    # is still read, though not kept: a client that only listens once it has
    # sent everything would otherwise never see the answer. (One that asks
    # with "Expect: 100-continue" is waiting for it.)
    private def admit_upload(req : Req) : Identity?
      creator = creator_for(req)
      rate_check!(req) if unprotected?
      drain(req) unless creator
      creator
    rescue e : Service::Error
      drain(req)
      raise e
    end

    private def drain(req : Req) : Nil
      limit = Superconf.max_body_size + MAX_UPLOAD_OVERHEAD
      return if (len = req.request.content_length) && len > limit
      return if req.request.headers["Expect"]?
      req.request.body.try { |body| CappedIO.new(body, limit).skip_to_end }
    rescue Service::Error | CappedIO::Broken
      # too large after all, or the client is gone
    end

    # Ceiling for bodies that carry only a few short fields.
    SMALL_BODY = 64_i64 * 1024

    # Parses multipart or urlencoded bodies into fields + attachments.
    # The size limit is enforced while reading: chunked requests carry no
    # Content-Length, so the header check alone cannot bound them.
    private def parse_form(req : Req, limit : Int64 = Superconf.max_body_size + MAX_UPLOAD_OVERHEAD) : {Hash(String, String), Array(Attachment)}
      fields = {} of String => String
      files = [] of Attachment
      r = req.request
      if (len = r.headers["Content-Length"]?.try(&.to_i64?)) && len > limit
        raise Service::Error.new("invalid", "Request too large")
      end
      body = r.body || return {fields, files}
      capped = CappedIO.new(body, limit)
      ct = r.headers["Content-Type"]?.to_s
      if ct.starts_with?("multipart/form-data")
        boundary = MIME::Multipart.parse_boundary(ct) || raise Service::Error.new("invalid", "Malformed multipart body")
        MIME::Multipart.parse(capped, boundary) do |headers, content|
          name, filename = disposition(headers["Content-Disposition"]?.to_s.scrub)
          if filename
            data = content.getb_to_end
            files << Attachment.new(File.basename(filename), (headers["Content-Type"]? || "application/octet-stream").scrub, data)
            raise Service::Error.new("invalid", "Too many attachments") if files.size > Superconf.max_attachments
          else
            fields[name] = field_value(name, content.gets_to_end)
          end
        end
      else
        URI::Params.parse(capped.gets_to_end).each { |k, v| fields[k] = field_value(k, v) }
      end
      {fields, files}
    rescue MIME::Multipart::Error | ArgumentError # the last from bad part headers
      raise Service::Error.new("invalid", "Malformed multipart body")
    end

    # Field name and file name (nil for a plain field) of a form part. The
    # standard library's parser cannot handle ";" within a name. A quote ends
    # a value only before ";" or the end: browsers leave backslashes alone,
    # while other clients escape quotes with them.
    private def disposition(header : String) : {String, String?}
      values = {} of String => String
      header.scan(/;\s*(name|filename)=(?:"(.*?)"(?=\s*(?:;|\z))|([^\s";]+))/i) do |found|
        values[found[1].downcase] ||= found[2]?.try(&.gsub(/\\(["\\])/, "\\1")) || found[3]? || ""
      end
      name = values["name"]? || raise Service::Error.new("invalid", "Malformed multipart body")
      {name, values["filename"]?.presence}
    end

    # Everything but the content and the password is matched against regexes,
    # which raise on invalid UTF-8. Those two are kept byte for byte.
    private def field_value(name : String, value : String) : String
      name.in?("text", "password") ? value : value.scrub
    end

    # A hundred years: far enough, and well inside what Time can represent.
    MAX_HOURS = 876_000

    # A present, non-empty numeric field must parse and be non-negative:
    # falling back on garbage would silently pick the most permissive
    # setting (no expiry, unlimited views/failures, no deletion).
    private def float!(value : String, label : String) : Float64
      num = value.to_f?
      # NaN compares false with everything, so it needs its own check.
      raise Service::Error.new("invalid", "#{label} must be a non-negative number") if num.nil? || num.nan? || num < 0
      raise Service::Error.new("invalid", "#{label} must be at most #{MAX_HOURS} hours") if num > MAX_HOURS
      num
    end

    private def int!(value : String, label : String) : Int32
      num = value.to_i?
      raise Service::Error.new("invalid", "#{label} must be a non-negative whole number") if num.nil? || num < 0
      num
    end

    private def input_from(f : Hash(String, String), files : Array(Attachment)) : {Service::Input, String?}
      pin_enabled = f.has_key?("pin_enabled") ? truthy?(f["pin_enabled"]) : !f["pin"]?.to_s.empty?
      pin = pin_enabled ? (f["pin"]?.presence || random_pin) : nil
      pw_enabled = f.has_key?("password_enabled") ? truthy?(f["password_enabled"]) : !f["password"]?.to_s.empty?
      password = pw_enabled ? f["password"]?.presence : nil
      raise Service::Error.new("invalid", "Password protection is on but no password was given") if pw_enabled && password.nil?
      # Absent field (API/CLI) => server default; present but empty => unlimited/never.
      ttl = f.has_key?("ttl_hours") ? f["ttl_hours"].presence.try { |val| float!(val, "Expiry") } : Superconf.default_ttl_hours
      max_views = f.has_key?("max_views") ? f["max_views"].presence.try { |val| int!(val, "Max views") } : default_max_views(f["visibility"]? || "guests")
      max_views = nil if max_views == 0
      emails = Config.expand_emails(Config.list(f["emails"]?.to_s))
      if !emails.empty? && Meta.audience(f["visibility"]? || "guests") == "guests"
        raise Service::Error.new("invalid", "An email restriction needs users or admins visibility: guests are not signed in")
      end
      input = Service::Input.new(
        title: f["title"]?.try(&.strip).presence,
        text: f["text"]?.to_s,
        files: files,
        visibility: f["visibility"]? || "guests",
        emails: emails,
        ips: Config.list(f["ips"]?.to_s),
        pin: pin,
        password: password,
        max_views: max_views,
        ttl_hours: ttl,
        cli_only: checkbox(f, "cli_only"),
        team_meta: f.has_key?("team_meta") ? truthy?(f["team_meta"]) : Superconf.default_team_meta, # absent (API/CLI) => configured default
        author_meta: checkbox(f, "author_meta"),
        author_view: checkbox(f, "author_view"),
        author_manage: checkbox(f, "author_manage"),
        admin_meta: checkbox(f, "admin_meta"),
        admin_view: checkbox(f, "admin_view"),
        admin_manage: checkbox(f, "admin_manage"),
        log_ips: checkbox(f, "log_ips"),
        max_failures: f.has_key?("max_failures") ? (f["max_failures"].presence.try { |val| int!(val, "Max view failures") } || 0) : Superconf.default_max_failures,
        delete_after_hours: f["delete_after_hours"]?.presence.try { |val| float!(val, "Delete after") }, # absent or empty => never deleted
        delete_on_retrieval: checkbox(f, "delete_on_retrieval"),
      )
      {input, pin}
    end

    private def create_web(req : Req)
      id = admit_upload(req) || return redirect(req, "/login?next=/")
      bools = FORM_CHECKBOXES.keys << "team_meta"
      fields, files = parse_form(req)
      # HTML checkboxes are simply absent when unchecked. PIN/password are plain
      # fields: empty means off (input_from handles that when *_enabled is absent).
      bools.each { |k| fields[k] = fields[k]? || "false" }
      restrict_fields!(req, fields)
      # Browsers send textarea line breaks as CRLF whatever was typed.
      fields["text"]?.try { |body| fields["text"] = body.gsub("\r\n", "\n") }
      begin
        input, _ = input_from(fields, files)
        c = @svc.create(input, id, req.service_request)
        render(req, "created.html", created_vars(req, c))
      rescue e : Service::Error
        f = default_form(team_capable?(req.identity))
        fields.each { |k, v| f[k] = v }
        bools.each { |k| f[k] = truthy?(fields[k]?) }
        # Canonical audience so the right visibility tile is re-checked.
        fields["visibility"]?.try { |v| f["visibility"] = Meta.audience(v) }
        render(req, "index.html", form_vars(f, e.message), 400)
      end
    end

    # Label/value lines shown under the URL in the share box (only what is
    # set). The PIN/password values exist only at creation time — later
    # renders (the detail page) pass nil, and if the paste has one, the line
    # still appears with a placeholder so the box isn't copy/pasted as if
    # complete.
    private def share_details(m : Meta, pin : String?, password : String?) : Array(Array(String))
      rows = [] of Array(String)
      add = ->(k : String, v : String) { rows << [(k + ":").ljust(10), v] }
      add.call("PIN", pin || "(can't be displayed)") if m.pin?
      add.call("Password", password || "(can't be displayed)") if m.password?
      add.call("Emails", m.emails.join(" ")) unless m.emails.empty?
      add.call("IPs", m.ips.join(" ")) unless m.ips.empty?
      add.call("Expires", fmt_time(m.expires_at))
      add.call("Views", m.max_views.try { |v| "max #{v}" } || "unlimited")
      add.call("Failures", "expires after #{m.max_failures} failed attempts") if m.max_failures > 0
      m.delete_desc.try { |desc| add.call("Delete", desc) }
      add.call("CLI only", "yes") if m.cli_only?
      access = case m.audience
               when "guests" then "guests (no login needed)"
               when "admins" then "admins (admin status required)"
               else               "users (login required)"
               end
      add.call("Access", access)
      rows
    end

    private def created_vars(req : Req, c : Service::Created)
      {
        "details"     => share_details(c.meta, c.pin, c.password),
        "title"       => "Paste created",
        "id"          => c.id,
        "id_fmt"      => Ids.format(c.id),
        "url"         => req.url("/p/#{Ids.format(c.id)}"),
        "pin"         => c.pin,
        "password"    => c.meta.password?,
        "flags"       => c.meta.flags,
        "expires"     => fmt_time(c.meta.expires_at),
        "attachments" => c.meta.attachments.map { |a| {"name" => a.name, "size" => a.size} },
      }
    end
  end
end
