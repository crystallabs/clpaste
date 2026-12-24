module Clpaste
  # The pastes list and the per-paste settings + log page with its peek/expire/delete actions.
  class Server
    # ---- team / admin -------------------------------------------------------

    # Admins page through the table itself. A user's list is the subset of
    # pastes granting them metadata, known only after decrypting each one,
    # so it is filtered in full and paged in memory.
    private def list(req : Req)
      identity = require_user(req)
      admin = identity.admin?
      size = Superconf.list_page_size
      page = (req.query("page").try(&.to_i64?) || 1_i64).clamp(1_i64, 1_000_000_i64).to_i
      offset = (page - 1).to_i64 * size
      if admin && size > 0
        total = @svc.count
        rows = @svc.list_all(size, offset)
      else
        all = @svc.list_all.select { |_, meta| admin || Access.team_meta?(meta, identity) }
        total = all.size.to_i64
        rows = size > 0 ? (offset < all.size ? all[offset.to_i, size] : all.class.new) : all
      end
      pages = size > 0 ? {(total + size - 1) // size, 1_i64}.max : 1_i64
      render(req, "list.html", {
        "title"   => "Pastes",
        "heading" => "Pastes",
        "rows"    => rows.map { |row, meta| row_vars(row, meta) },
        "admin"   => admin,
        "total"   => total,
        "page"    => page,
        "pages"   => pages,
      })
    end

    private def row_vars(row : Repo::Row, meta : Meta)
      size = meta.text_size + meta.attachments.sum(&.size)
      {
        "id_fmt"  => Ids.format(row.id),
        "href"    => "/pastes/#{row.id}",
        "title"   => meta.title || "",
        "creator" => meta.creator,
        "created" => fmt_time(meta.created_at),
        "expires" => meta.expired? ? "#{fmt_time(meta.expired_at)} (expired)" : fmt_time(meta.expires_at),
        "views"   => meta.max_views ? "#{meta.views}/#{meta.max_views}" : meta.views.to_s,
        "size"    => meta.expired? ? "" : "#{size} B#{meta.attachments.empty? ? "" : " (#{meta.attachments.size} files)"}",
        "flags"   => meta.flags,
        "expired" => meta.expired?,
      }
    end

    # What a role may do on this paste, for the detail Settings table.
    private def perm_desc(meta_ok : Bool, view_ok : Bool, manage_ok : Bool? = nil) : String
      granted = [] of String
      granted << "manage" if manage_ok
      granted << "see metadata" if meta_ok
      granted << "peek paste" if view_ok
      granted.empty? ? "nothing" : granted.join(", ")
    end

    private def detail(req : Req, raw_id : String)
      identity = require_user(req)
      admin = identity.admin?
      id, meta = load_paste(req, raw_id) || return
      base = "/pastes/#{id}"
      can_view = !meta.expired? && Access.peek?(meta, identity)
      manage = Access.manage?(meta, identity)
      common = {
        "title"           => "Paste #{Ids.format(id)}",
        "id_fmt"          => Ids.format(id),
        "meta"            => {"expired" => meta.expired?},
        "admin"           => admin,
        "can_view"        => can_view,
        "can_expire"      => !meta.expired? && manage,
        "can_delete"      => manage,
        "view_href"       => "#{base}/view",
        "admin_view_href" => "#{base}/admin-view",
        "expire_href"     => "#{base}/expire",
        "delete_href"     => "#{base}/delete",
      }
      unless Access.team_meta?(meta, identity)
        # Friendly page, same layout: no tables, just the actions this
        # identity does hold on the paste.
        return render(req, "detail.html", common.merge({"denied" => true}), 403)
      end
      @svc.log(id, admin ? "admin_meta" : "user_meta", meta, req.service_request)
      settings = [
        ["Title", meta.title || "—"], ["Access permissions", meta.audience], ["Creator", meta.creator],
        ["Created", fmt_time_s(meta.created_at)], ["Expires", fmt_time_s(meta.expires_at)],
      ]
      settings << ["Views", meta.max_views ? "#{meta.views} of max #{meta.max_views}" : "#{meta.views} (unlimited)"]
      settings << ["Expired", "#{fmt_time_s(meta.expired_at)} (#{meta.expiry_reason})"] if meta.expired?
      settings.concat [
        ["PIN", meta.pin? ? "yes" : "no"], ["Password", meta.password? ? "yes" : "no"],
        ["Restricted to emails", meta.emails.empty? ? (meta.public? ? "n/a (guest paste)" : "unrestricted") : meta.emails.join(", ")],
        ["Allowed IPs", meta.ips.empty? ? "any" : meta.ips.join(", ")],
        ["CLI only", meta.cli_only? ? "yes" : "no"],
        ["Delete", meta.delete_desc || "never"],
        ["Author can", perm_desc(meta.author_meta?, meta.author_view?, meta.author_manage?)],
        ["Admins can", perm_desc(meta.admin_meta?, meta.admin_view?, meta.admin_manage?)],
        ["Users can", perm_desc(meta.team_meta?, false)],
        ["IPs logged", meta.log_ips? ? "yes" : "no"],
        ["Max failed attempts", meta.max_failures > 0 ? meta.max_failures.to_s : "unlimited"],
        ["Text size", "#{meta.text_size} B"],
        ["Attachments", meta.attachments.empty? ? "none" : meta.attachments.map { |a| "#{a.name} (#{a.size} B)" }.join(", ")],
      ]
      meta.delete_at.try { |due| settings << ["Deletes", fmt_time_s(due)] }
      log = @repo.log_for(id).map do |e|
        {"at" => fmt_time(e.at), "action" => e.action, "identity" => e.identity || "", "ip" => e.ip || "", "channel" => e.channel, "detail" => e.detail || ""}
      end
      share = if can_view
                {
                  "share"       => true,
                  "url"         => req.url("/p/#{Ids.format(id)}"),
                  "details"     => share_details(meta, nil, nil),
                  "attachments" => meta.attachments.map { |a| {"name" => a.name, "size" => a.size} },
                  "flags"       => meta.flags,
                }
              else
                {"share" => false}
              end
      render(req, "detail.html", common.merge(share).merge({"denied" => false, "settings" => settings, "log" => log}))
    end

    # Normalises a paste ID from the path and loads its metadata, rendering
    # the error page and returning nil when either step fails.
    private def load_paste(req : Req, raw_id : String) : {String, Meta}?
      id = Ids.normalize(raw_id)
      unless id
        message(req, "Invalid ID", "Not a valid paste ID.", 400)
        return
      end
      found = @svc.meta_for(id)
      unless found
        message(req, "No such paste", "", 404)
        return
      end
      {id, found[1]}
    end

    private def view_uncounted(req : Req, raw_id : String, admin : Bool)
      identity = admin ? require_admin(req) : require_user(req)
      id, meta = load_paste(req, raw_id) || return
      unless Access.peek?(meta, identity)
        return message(req, "Not possible", "This paste does not grant you access to peek at its content.", 403, "warning")
      end
      password = nil
      if req.request.method == "POST"
        rate_check!(req)
        fields, _ = parse_form(req, SMALL_BODY)
        password = fields["password"]?
      end
      note = admin && meta.password? ? "This paste is password-protected: its content key is wrapped with the password, so viewing requires the password even for admins." : nil
      if meta.password? && password.to_s.empty?
        @svc.log(id, "prompt", meta, req.service_request, "need_password")
        return render(req, "gate.html", {"title" => "Password", "id_fmt" => Ids.format(id), "need_password" => true, "action" => req.path, "peek" => true, "note" => note})
      end
      begin
        r = @svc.view_uncounted(id, req.service_request(nil, password), admin ? "admin_view" : "user_view", want_ticket: true)
        render_paste(req, r)
      rescue e : Service::Error
        web_retrieve_error(req, id, e, action: req.path, note: note)
      end
    end

    private def expire(req : Req, raw_id : String)
      identity = require_user(req)
      id, meta = load_paste(req, raw_id) || return
      unless Access.manage?(meta, identity)
        return message(req, "Not possible", "This paste does not grant you permission to expire it.", 403, "warning")
      end
      @svc.expire(id, "expired by #{identity.email}", req.service_request)
      redirect(req, "/pastes/#{id}", 303)
    end

    private def delete_paste(req : Req, raw_id : String)
      identity = require_user(req)
      id, meta = load_paste(req, raw_id) || return
      unless Access.manage?(meta, identity)
        return message(req, "Not possible", "This paste does not grant you permission to delete it.", 403, "warning")
      end
      @svc.delete(id)
      redirect(req, "/pastes", 303)
    end
  end
end
