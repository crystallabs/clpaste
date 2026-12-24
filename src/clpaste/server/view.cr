module Clpaste
  # Counted retrieval over the web, the PIN/password gate and attachment downloads.
  class Server
    # ---- retrieve (web) -----------------------------------------------------

    # Paste-ID box on the sign-in page: anyone may jump to a paste by ID.
    private def view_by_id(req : Req)
      id = Ids.normalize(req.query("id").to_s) || return message(req, "Invalid ID", "Paste IDs are #{Superconf.id_digits} digits (dashes optional).", 400)
      redirect(req, "/p/#{Ids.format(id)}")
    end

    # Navbar "Find" form: admins jump to a paste's detail page by ID.
    private def find_paste(req : Req)
      require_admin(req)
      id = Ids.normalize(req.query("id").to_s) || return message(req, "Invalid ID", "Paste IDs are #{Superconf.id_digits} digits (dashes optional).", 400)
      @svc.meta_for(id) || return message(req, "No such paste", "There is no paste with ID #{Ids.format(id)}.", 404)
      redirect(req, "/pastes/#{id}")
    end

    private def view_web_post(req : Req, raw_id : String)
      rate_check!(req)
      fields, _ = parse_form(req, SMALL_BODY)
      retrieve_web(req, raw_id, fields["pin"]?, fields["password"]?)
    end

    # Every web retrieval attempt (GET or POST, valid ID or not) counts
    # against the per-IP rate limit, so IDs cannot be scanned for.
    private def view_web(req : Req, raw_id : String)
      # Any error makes the browser drop the prefetch and load the page
      # normally once it is really opened.
      return message(req, "Not opened yet", "Open the link to view the paste.", 403) if prefetch?(req)
      rate_check!(req)
      retrieve_web(req, raw_id, nil, nil)
    end

    PREFETCH_HEADERS = {"Sec-Purpose", "Purpose", "X-Purpose", "X-Moz"}

    private def prefetch?(req : Req) : Bool
      PREFETCH_HEADERS.any? { |name| req.request.headers[name]?.to_s.includes?("prefetch") || req.request.headers[name]? == "preview" }
    end

    private def retrieve_web(req : Req, raw_id : String, pin : String?, password : String?)
      id = Ids.normalize(raw_id) || return message(req, "Invalid ID", "Not a valid paste ID.", 400)
      begin
        r = @svc.retrieve(id, req.service_request(pin, password), want_ticket: true)
        render_paste(req, r)
      rescue e : Service::Error
        web_retrieve_error(req, id, e)
      end
    end

    private def web_retrieve_error(req : Req, id : String, e : Service::Error, action : String? = nil, note : String? = nil)
      case e.code
      when "need_login"
        render(req, "gate.html", {"title" => "Sign in", "id_fmt" => Ids.format(id), "need_login" => true, "next" => req.path}, 401)
      when "need_pin", "need_password", "bad_pin", "bad_password"
        meta = @svc.meta_for(id).try(&.[1])
        render(req, "gate.html", {
          "title"         => "Protected paste",
          "id_fmt"        => Ids.format(id),
          "need_pin"      => action.nil? && (meta.try(&.pin?) || false),
          "need_password" => meta.try(&.password?) || false,
          "error"         => e.code.starts_with?("bad_") ? e.message : nil,
          "note"          => note,
          "action"        => action || "/p/#{id}",
          "peek"          => !action.nil?, # an explicit action means a peek route, not a counted view
        }, e.code.starts_with?("bad_") ? 403 : 200)
      when "not_found"
        message(req, "No such paste", "There is no paste with ID #{Ids.format(id)}.", 404)
      when "expired", "gone"
        message(req, "Paste unavailable", e.message.to_s, 410, "danger", home: false)
      else
        message(req, "Access denied", e.message.to_s, 403, "danger")
      end
    end

    private def render_paste(req : Req, r : Service::Retrieved)
      files = r.body.files.map_with_index do |file, i|
        {"name" => file.name, "size" => file.data.size, "content_type" => file.content_type,
         "href" => r.ticket ? "/p/#{r.id}/f/#{i}?t=#{r.ticket}" : ""}
      end
      status = r.counted ? Service.status_message(r.meta, r.expired_now) : "Peek — not counted as a view, but logged. " + Service.status_message(r.meta, false)
      render(req, "paste.html", {
        "title"          => r.meta.title || "Paste #{Ids.format(r.id)}",
        "id_fmt"         => Ids.format(r.id),
        "meta"           => {"title" => r.meta.title, "creator" => r.meta.creator, "created_at" => fmt_time(r.meta.created_at)},
        "status"         => status,
        "status_kind"    => r.expired_now ? "danger" : "info",
        "text"           => r.body.text,
        "files"          => files,
        "ticket"         => r.ticket,
        "ticket_minutes" => Superconf.ticket_ttl.total_minutes.to_i,
      })
    end

    private def attachment(req : Req, raw_id : String, index : String)
      id = Ids.normalize(raw_id) || return message(req, "Invalid ID", "Not a valid paste ID.", 400)
      body = @svc.ticket(req.query("t").to_s, id) || return message(req, "Link expired", "This download link is no longer valid. View the paste again.", 410)
      f = index.to_u16?.try { |i| body.files[i]? } || return message(req, "Not found", "No such attachment.", 404)
      # Both values are uploader-supplied and go into response headers: a
      # control character in them would make the header write raise.
      ctype = f.content_type
      req.response.content_type = ctype =~ /\A[^\x00-\x1f\x7f]+\z/ ? ctype : "application/octet-stream"
      req.response.headers["Cache-Control"] = "no-store"
      req.response.headers["X-Content-Type-Options"] = "nosniff"
      req.response.headers["Referrer-Policy"] = "no-referrer"
      req.response.headers["Content-Disposition"] = %(attachment; filename="#{f.name.gsub('"', "'").gsub(/[\x00-\x1f\x7f]/, "_")}")
      req.response.headers["Content-Length"] = f.data.size.to_s
      req.response.write f.data
    end
  end
end
