module Clpaste
  # The JSON API used by the CLI.
  class Server
    # ---- JSON API -----------------------------------------------------------

    private def api_whoami(req : Req)
      id = req.identity || return json_error(req.ctx, "need_login", "Not logged in")
      json(req.ctx, {"email" => id.email, "name" => id.name, "admin" => id.admin?})
    end

    private def api_logout(req : Req)
      if s = req.session
        @repo.delete_session(s.id)
      end
      json(req.ctx, {"ok" => true})
    end

    private def api_create(req : Req)
      id = creator_for(req) || return json_error(req.ctx, "need_login", "Login required (run `clpaste login`)")
      rate_check!(req) if unprotected?
      fields, files = parse_form(req)
      restrict_fields!(req, fields)
      input, _ = input_from(fields, files)
      c = @svc.create(input, id, req.service_request)
      id_fmt = Ids.format(c.id)
      json(req.ctx, {
        "id" => c.id, "id_fmt" => id_fmt, "url" => req.url("/p/#{id_fmt}"), "pin" => c.pin,
        "flags" => c.meta.flags, "expires_at" => c.meta.expires_at.try(&.to_rfc3339),
      }, 201)
    end

    private def api_get(req : Req, raw_id : String)
      id = Ids.normalize(raw_id) || return json_error(req.ctx, "invalid", "Not a valid paste ID")
      rate_check!(req)
      # Secrets travel in headers only: a query string ends up in proxy and
      # access logs.
      h = req.request.headers
      pin = h["X-Clpaste-Pin"]?
      password = h["X-Clpaste-Password"]?
      r = @svc.retrieve(id, req.service_request(pin, password), want_ticket: false)
      json(req.ctx, {
        "id"              => r.id,
        "id_fmt"          => Ids.format(r.id),
        "title"           => r.meta.title,
        "creator"         => Superconf.show_meta ? r.meta.creator : nil,
        "created_at"      => Superconf.show_meta ? r.meta.created_at.to_rfc3339 : nil,
        "text"            => r.body.text,
        "files"           => r.body.files.map { |file| {"name" => file.name, "content_type" => file.content_type, "data" => Base64.strict_encode(file.data)} },
        "message"         => Service.status_message(r.meta, r.expired_now),
        "expired_now"     => r.expired_now,
        "remaining_views" => r.meta.remaining_views,
        "expires_at"      => r.meta.expires_at.try(&.to_rfc3339),
      })
    end
  end
end
