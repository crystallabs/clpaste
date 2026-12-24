require "./spec_helper"

# A minimal fake OpenID provider: discovery, authorize (auto-approves),
# token (unsigned id_token), userinfo.
class FakeIdP
  getter issuer : String
  property email = "alice@example.com"
  property name = "Alice"
  property groups = [] of String
  @server : HTTP::Server
  @nonce = ""
  @challenge = ""

  def initialize
    @server = HTTP::Server.new { |ctx| handle(ctx) }
    addr = @server.bind_tcp("127.0.0.1", 0)
    @issuer = "http://127.0.0.1:#{addr.port}"
    spawn { @server.listen }
  end

  def close
    @server.close
  end

  private def handle(ctx)
    r = ctx.request
    ctx.response.content_type = "application/json"
    case r.path
    when "/.well-known/openid-configuration"
      ctx.response.print({
        "issuer" => @issuer, "authorization_endpoint" => "#{@issuer}/authorize",
        "token_endpoint" => "#{@issuer}/token", "userinfo_endpoint" => "#{@issuer}/userinfo",
      }.to_json)
    when "/authorize"
      q = r.query_params
      @nonce = q["nonce"]
      q["code_challenge_method"].should eq("S256")
      @challenge = q["code_challenge"]
      ctx.response.status_code = 302
      ctx.response.headers["Location"] = "#{q["redirect_uri"]}?code=CODE123&state=#{q["state"]}"
    when "/token"
      body = URI::Params.parse(r.body.try(&.gets_to_end) || "")
      body["code"].should eq("CODE123")
      Clpaste::Crypto.sha256_b64url(body["code_verifier"]).should eq(@challenge) # PKCE
      r.headers["Authorization"]?.to_s.should start_with("Basic ")
      payload = {"iss" => @issuer, "aud" => "cid", "exp" => (Time.utc + 5.minutes).to_unix, "nonce" => @nonce,
                 "sub" => "u1", "email" => @email, "name" => @name}.to_json
      b64 = ->(s : String) { Base64.urlsafe_encode(s, padding: false) }
      ctx.response.print({"access_token" => "AT", "id_token" => "#{b64.call(%({"alg":"none"}))}.#{b64.call(payload)}.sig"}.to_json)
    when "/userinfo"
      r.headers["Authorization"]?.should eq("Bearer AT")
      ctx.response.print({"sub" => "u1", "email" => @email, "name" => @name, "groups" => @groups}.to_json)
    else
      ctx.response.status_code = 404
    end
  end
end

# Tiny cookie-carrying client that does not follow redirects.
class Browser
  property cookie : String? = nil
  getter login_cookies = {} of String => String
  @base : String

  def initialize(@base)
  end

  def req(method, path, body = nil, headers = HTTP::Headers.new)
    jar = [] of String
    cookie.try { |value| jar << "clpaste_session=#{value}" }
    login_cookies.each { |name, value| jar << "#{name}=#{value}" }
    headers["Cookie"] = jar.join("; ") unless jar.empty?
    res = HTTP::Client.exec(method, @base + path, headers: headers, body: body)
    if (sc = res.headers["Set-Cookie"]?) && (m = sc.match(/clpaste_session=([^;]*)/))
      @cookie = m[1].empty? ? nil : m[1]
    end
    res.headers["Set-Cookie"]?.try(&.match(/(clpaste_login_[^=]*)=([^;]*)/)).try { |found| login_cookies[found[1]] = found[2] }
    res
  end

  def get(path, headers = HTTP::Headers.new)
    req("GET", path, nil, headers)
  end

  def post(path, form : Hash(String, String), headers = HTTP::Headers.new)
    headers["Content-Type"] = "application/x-www-form-urlencoded"
    req("POST", path, URI::Params.encode(form), headers)
  end

  def multipart(path, fields : Hash(String, String), files = {} of String => Bytes)
    io = IO::Memory.new
    b = HTTP::FormData::Builder.new(io)
    fields.each { |k, v| b.field(k, v) }
    files.each { |name, data| b.file("files", IO::Memory.new(data), HTTP::FormData::FileMetadata.new(filename: name)) }
    b.finish
    req("POST", path, io.to_s, HTTP::Headers{"Content-Type" => b.content_type})
  end

  # Web login through the fake IdP: /login -> IdP -> callback.
  def login
    r1 = get("/login")
    r1.status_code.should eq(302)
    r2 = HTTP::Client.get(r1.headers["Location"])
    r2.status_code.should eq(302)
    cb = URI.parse(r2.headers["Location"])
    r3 = get("#{cb.path}?#{cb.query}")
    r3.status_code.should eq(302)
    cookie.should_not be_nil
    r3
  end
end

describe Clpaste::Server do
  idp = FakeIdP.new
  repo = fresh_repo("http")
  svc = Clpaste::Service.new(repo, MASTER)
  Superconf.oidc_issuer = idp.issuer
  Superconf.oidc_client_id = "cid"
  Superconf.oidc_client_secret = "sec"
  Superconf.admin_claim = "groups=clpaste-admins"
  Superconf.rate_limit = 1000
  oidc = Clpaste::OIDC.new(idp.issuer, "cid", "sec", "openid email", "basic")
  server = Clpaste::Server.new(svc, Clpaste::Views.new(""), oidc, repo)
  http = server.bind("127.0.0.1", 0)
  port = http.addresses.first.as(Socket::IPAddress).port
  spawn { http.listen }
  # No base_url configured: the server must derive it from the Host header.
  base = "http://127.0.0.1:#{port}"

  it "serves static assets and the login page to guests" do
    b = Browser.new(base)
    b.get("/static/bootstrap.min.css").status_code.should eq(200)
    plain = b.get("/static/bootstrap.min.css", HTTP::Headers{"Accept-Encoding" => "gzip;q=0, identity"})
    plain.headers["Content-Encoding"]?.should be_nil
    b.get("/static/app.css", HTTP::Headers{"Accept-Encoding" => "br, GZIP;q=0.5"}).headers["Content-Encoding"].should eq("gzip")
    packed = b.get("/static/bootstrap.min.css", HTTP::Headers{"Accept-Encoding" => "gzip"}) # set by hand => not decoded by the client
    packed.headers["Content-Encoding"].should eq("gzip")
    packed.body.bytesize.should be < plain.body.bytesize // 4
    Compress::Gzip::Reader.open(IO::Memory.new(packed.body), &.gets_to_end).should eq(plain.body)
    b.get("/static/app.css").headers["Content-Type"].should contain("text/css")
    b.get("/static/../etc/passwd").status_code.should eq(404)
    r = b.get("/")
    r.status_code.should eq(200)
    r.body.should contain("Sign in")
    # "no-referrer" would turn the Origin of our own form posts into "null".
    r.headers["Referrer-Policy"].should eq("same-origin")
    # Inline scripts run only with the per-request nonce.
    nonce = r.body.match!(/<script nonce="([^"]+)"/)[1]
    r.headers["Content-Security-Policy"].should contain("script-src 'nonce-#{nonce}'")
    r.body.should_not contain("<script>")
    # Guests get the paste-ID box both on the sign-in card and in the navbar.
    r.body.should contain(%(action="/view"))
    r.body.should contain(">View</button>")
    r.body.should contain("openform")
    v = b.get("/view?id=123-456-789")
    v.status_code.should eq(302)
    v.headers["Location"].should eq("/p/123-456-789")
    b.get("/view?id=12").status_code.should eq(400)
    b.get("/healthz").body.should eq("ok clpaste #{Clpaste::VERSION} #{Clpaste::GIT_SHA}")
    HTTP::Client.head("#{base}/healthz").status_code.should eq(200)
    b.get("/pastes").status_code.should eq(302)
    b.get("/api/pastes").status_code.should eq(404)
  end

  it "logs in via OIDC, creates a paste through the form, retrieves it with PIN, and enforces cli-only" do
    b = Browser.new(base)
    b.login.headers["Location"].should eq("/")
    {"//evil.example", "/\\evil.example", "/\t/evil.example", "https://evil.example"}.each do |target|
      b.get("/login?next=#{URI.encode_www_form(target)}").headers["Location"].should eq("/")
    end
    b.get("/login?next=/pastes%3Fpage%3D2").headers["Location"].should eq("/pastes?page=2")
    b.get("/").body.should contain("New paste")

    r = b.multipart("/paste", {"title" => "hello", "text" => "top secret", "visibility" => "public",
                               "pin_enabled" => "on", "pin" => "4321", "max_views" => "1", "ttl_hours" => "1",
                               "max_failures" => "3"}, {"note.txt" => "attached".to_slice, "second.bin" => "zz".to_slice})
    r.status_code.should eq(200)
    r.body.should contain("second.bin")
    id = r.body.match!(/\/p\/([0-9-]+)/)[1]
    r.body.should contain("PIN:      4321")

    anon = Browser.new(base)
    g = anon.get("/p/#{id}")
    g.status_code.should eq(200)
    g.body.should contain(%(name="pin"))
    bad = anon.post("/p/#{id}", {"pin" => "0000"})
    bad.status_code.should eq(403)
    bad.body.should contain("Wrong PIN")
    ok = anon.post("/p/#{id}", {"pin" => "4321"})
    ok.status_code.should eq(200)
    ok.body.should contain("top secret")
    ok.body.should contain("expired")
    href = ok.body.match!(/href="(\/p\/[0-9]+\/f\/0\?t=[^"]+)"/)[1]
    dl = anon.get(href)
    dl.status_code.should eq(200)
    dl.body.should eq("attached")
    ok.body.scan(/\/f\/\d+\?t=/).size.should eq(2)
    dl.headers["Content-Disposition"].should contain("note.txt")
    dl.headers["Cache-Control"].should eq("no-store")
    anon.get(href.sub("/f/0", "/f/x")).status_code.should eq(404)
    anon.get(href.sub("/f/0", "/f/-1")).status_code.should eq(404)
    anon.get("/p/#{id}").status_code.should eq(410)

    # cli-only
    # PIN/password are plain fields: empty => off, non-empty => on
    r = b.multipart("/paste", {"text" => "cli stuff", "visibility" => "public", "pin" => "", "password" => "", "cli_only" => "on", "ttl_hours" => ""})
    r.body.should_not contain(">pin<")
    r.body.should_not contain(">password<")
    r.body.should_not contain("team-meta") # web form: unchecked box => off
    home = b.get("/").body
    home.should contain(%(id="author_meta" checked)) # ...but the form defaults its boxes on
    r.body.should contain("views:1")                 # public default when the field is absent
    id2 = r.body.match!(/\/p\/([0-9-]+)/)[1]
    b.multipart("/paste", {"text" => "priv default", "visibility" => "private", "pin_enabled" => ""}).body.should_not contain("views:") # private default: unlimited
    anon.get("/p/#{id2}").status_code.should eq(403)
    api = HTTP::Client.get("#{base}/api/pastes/#{id2}", headers: HTTP::Headers{"X-Clpaste-Client" => "spec"})
    api.status_code.should eq(200)
    api.headers["Cache-Control"].should eq("no-store")
    JSON.parse(api.body)["text"].should eq("cli stuff")
    # form validation error re-renders the form
    e = b.multipart("/paste", {"text" => "", "visibility" => "private", "pin_enabled" => "on", "pin" => "12"})
    e.status_code.should eq(400)
    e.body.should contain("PIN must be")
    # re-rendered form keeps checkboxes as submitted (regression: they all came back checked)
    e.body.should_not contain(%(id="cli_only" checked))
    e.body.should_not contain(%(id="log_ips" checked))
  end

  it "shows team/admin lists and details, honours team_meta, and expires" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    r = alice.multipart("/paste", {"text" => "for the team", "visibility" => "private", "pin_enabled" => "", "team_meta" => "on", "password_enabled" => "", "ttl_hours" => "2"})
    id = r.body.match!(/\/p\/([0-9-]+)/)[1].delete('-')
    # The author grants admins everything (no built-in admin exemption any more).
    r = alice.multipart("/paste", {"text" => "mine only", "visibility" => "private", "pin_enabled" => "", "ttl_hours" => "2", "max_views" => "",
                                   "admin_meta" => "on", "admin_view" => "on", "admin_manage" => "on"})
    id_private = r.body.match!(/\/p\/([0-9-]+)/)[1].delete('-')

    idp.email = "bob@example.com"
    bob = Browser.new(base)
    bob.login
    l = bob.get("/pastes")
    l.body.should contain(Clpaste::Ids.format(id))
    l.body.should_not contain(Clpaste::Ids.format(id_private))
    bob.get("/pastes/#{id_private}").status_code.should eq(403)
    d = bob.get("/pastes/#{id}")
    d.status_code.should eq(200)
    d.body.should contain("user_meta")
    # non-authors may never peek, even with team_meta on
    bob.get("/pastes/#{id}/view").status_code.should eq(403)
    bob.get("/pastes/#{id}/admin-view").status_code.should eq(403)
    bob.post("/pastes/#{id}/expire", {} of String => String).status_code.should eq(403)
    # guests get a sign-in gate for private pastes
    anon = Browser.new(base)
    gate = anon.get("/p/#{id_private}")
    gate.status_code.should eq(401)
    gate.body.should contain("/login?next=")
    # the private paste is still retrievable by bob as a user (no email list), and counted
    bob.get("/p/#{id_private}").body.should contain("mine only")

    idp.email = "root@example.com"
    idp.groups = ["clpaste-admins"]
    root = Browser.new(base)
    root.login
    root.get("/").body.should contain("admin")
    root.get("/admin").headers["Location"].should eq("/pastes")
    a = root.get("/pastes")
    a.body.should contain(Clpaste::Ids.format(id_private))
    # Admins page through the table; the badge shows the total.
    begin
      Superconf.list_page_size = 1
      total = svc.count
      p1 = root.get("/pastes").body
      p1.scan(/data-href=/).size.should eq(1)
      p1.should contain("Page 1 of #{total}")
      p1.should contain(%(href="/pastes?page=2"))
      root.get("/pastes?page=#{total}").body.scan(/data-href=/).size.should eq(1)
      root.get("/pastes?page=#{total + 1}").body.should contain("Nothing to show")
      root.get("/pastes?page=99999999999").body.should contain("Nothing to show") # clamped, not overflowed
      # Users' lists are filtered after decrypting, then paged the same way:
      # bob sees the two team pastes, one per page.
      alice.multipart("/paste", {"text" => "for the team too", "visibility" => "private", "pin_enabled" => "", "team_meta" => "on", "ttl_hours" => "2"})
      b1 = bob.get("/pastes").body
      b1.scan(/data-href=/).size.should eq(1)
      b1.should contain("Page 1 of 2")
      b1.should_not contain(Clpaste::Ids.format(id_private))
      bob.get("/pastes?page=2").body.scan(/data-href=/).size.should eq(1)
      bob.get("/pastes?page=3").body.should contain("Nothing to show")
    ensure
      Superconf.list_page_size = 100
    end
    root.get("/pastes/#{id_private}/admin-view").body.should contain("mine only")
    root.post("/pastes/#{id_private}/expire", {} of String => String).status_code.should eq(303)
    det = root.get("/pastes/#{id_private}")
    det.body.should contain("expired by root@example.com")
    det.body.should contain("admin_view")
    idp.groups = [] of String
  end

  it "deletes a paste on request of the creator or an admin, live or expired" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    r = alice.multipart("/paste", {"text" => "deletable", "visibility" => "public", "pin_enabled" => "",
                                   "ttl_hours" => "1", "max_views" => "", "author_manage" => "on"})
    id = r.body.match!(/\/p\/([0-9-]+)/)[1].delete('-')
    # another (non-admin) user may not delete it
    idp.email = "bob@example.com"
    bob = Browser.new(base)
    bob.login
    bob.post("/pastes/#{id}/delete", {} of String => String).status_code.should eq(403)
    # signed out meanwhile: the login leads back to the paste, not to the POST-only URL
    Browser.new(base).post("/pastes/#{id}/delete", {} of String => String).headers["Location"].should eq("/login?next=%2Fpastes%2F#{id}")
    # the creator may; every trace is gone
    alice.post("/pastes/#{id}/delete", {} of String => String).status_code.should eq(303)
    alice.get("/pastes/#{id}").status_code.should eq(404)
    # an expired paste can still be deleted (residual meta keeps the creator)
    r = alice.multipart("/paste", {"text" => "deletable too", "visibility" => "public", "pin_enabled" => "",
                                   "ttl_hours" => "1", "max_views" => "", "author_manage" => "on"})
    id = r.body.match!(/\/p\/([0-9-]+)/)[1].delete('-')
    alice.post("/pastes/#{id}/expire", {} of String => String).status_code.should eq(303)
    alice.post("/pastes/#{id}/delete", {} of String => String).status_code.should eq(303)
    alice.get("/pastes/#{id}").status_code.should eq(404)
  end

  it "enforces per-paste permissions with no built-in author/admin exemptions" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    mk = ->(extra : Hash(String, String)) do
      f = {"text" => "locked", "visibility" => "public", "pin_enabled" => "", "ttl_hours" => "1", "max_views" => ""}.merge(extra)
      alice.multipart("/paste", f).body.match!(/\/p\/([0-9-]+)/)[1].delete('-')
    end
    # An author granted meta but not peek cannot peek — and the share box
    # (gated by the peek permission) is absent from the detail page.
    id = mk.call({"author_meta" => "on", "author_manage" => "on"})
    d = alice.get("/pastes/#{id}")
    d.status_code.should eq(200)
    d.body.should_not contain("Share this link")
    alice.get("/pastes/#{id}/view").status_code.should eq(403)
    # With peek granted, the detail page shows the share box with the URL link.
    id_peek = mk.call({"author_meta" => "on", "author_manage" => "on", "author_view" => "on"})
    d = alice.get("/pastes/#{id_peek}")
    d.body.should contain("Share this link")
    d.body.should contain(%(<a href="http://127.0.0.1))
    # An author who unchecks their own meta box loses the detail page and
    # the list row, but keeps the granted manage actions.
    id2 = mk.call({"author_manage" => "on"})
    denied = alice.get("/pastes/#{id2}")
    denied.status_code.should eq(403)
    denied.body.should contain("not possible")
    denied.body.should contain(">Expire<")
    denied.body.should contain(">Delete<")
    alice.get("/pastes").body.should_not contain(Clpaste::Ids.format(id2))
    # A paste granting admins nothing shows admins nothing.
    id3 = mk.call({} of String => String)
    idp.email = "root@example.com"
    idp.groups = ["clpaste-admins"]
    root = Browser.new(base)
    root.login
    root.get("/pastes/#{id3}").status_code.should eq(403)
    root.get("/pastes/#{id3}/admin-view").status_code.should eq(403)
    root.post("/pastes/#{id3}/expire", {} of String => String).status_code.should eq(403)
    root.post("/pastes/#{id3}/delete", {} of String => String).status_code.should eq(403)
    # Manage without meta: the friendly denial page still offers the buttons.
    idp.email = "alice@example.com"
    id4 = mk.call({"admin_manage" => "on"})
    d4 = root.get("/pastes/#{id4}")
    d4.status_code.should eq(403)
    d4.body.should contain(">Expire<")
    root.post("/pastes/#{id4}/expire", {} of String => String).status_code.should eq(303)
    idp.groups = [] of String
    # Peek routes never verify PINs: the gate asks for the password only.
    id5 = mk.call({"pin_enabled" => "on", "pin" => "1234", "password" => "pw", "author_meta" => "on", "author_view" => "on"})
    bad = alice.post("/pastes/#{id5}/view", {"password" => "wrong"})
    bad.status_code.should eq(403)
    bad.body.should contain(%(name="password"))
    bad.body.should_not contain(%(name="pin"))
    ok = alice.post("/pastes/#{id5}/view", {"password" => "pw"})
    ok.status_code.should eq(200)
    ok.body.should contain("locked")
  end

  it "gates Find on admin, hides Home on expired pastes, and honours show_meta/show_version" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    r = alice.multipart("/paste", {"text" => "findable", "visibility" => "public", "pin_enabled" => "",
                                   "ttl_hours" => "1", "max_views" => "", "admin_meta" => "on", "admin_view" => "on", "admin_manage" => "on"})
    id = r.body.match!(/\/p\/([0-9-]+)/)[1].delete('-')

    # Non-admins get the navbar View box (to /view); Find and /open are admin-only.
    home = alice.get("/").body
    home.should contain(%(action="/view"))
    home.should contain(">View<")
    home.should_not contain(%(action="/open"))
    alice.get("/open?id=#{id}").status_code.should eq(403)
    Browser.new(base).get("/open?id=#{id}").status_code.should eq(302) # guest -> login

    idp.email = "root@example.com"
    idp.groups = ["clpaste-admins"]
    root = Browser.new(base)
    root.login
    root.get("/").body.should contain(">Find<")
    f = root.get("/open?id=#{Clpaste::Ids.format(id)}")
    f.status_code.should eq(302)
    f.headers["Location"].should eq("/pastes/#{id}")
    root.get("/open?id=000000001").status_code.should eq(404)
    # Admins get exactly the admin/guest view buttons, without the redundant team one.
    d = root.get("/pastes/#{id}")
    d.body.should contain("Peek as admin")
    d.body.should contain(">View</a>")
    d.body.should_not contain(">Peek</a>")
    idp.groups = [] of String

    anon = Browser.new(base)
    anon.get("/p/#{id}").body.should contain("from alice@example.com")
    begin
      Superconf.show_meta = false
      anon.get("/p/#{id}").body.should_not contain("from alice@example.com")
      api = HTTP::Client.get("#{base}/api/pastes/#{id}")
      JSON.parse(api.body)["creator"].raw.should be_nil
      JSON.parse(api.body)["created_at"].raw.should be_nil
      root.post("/pastes/#{id}/expire", {} of String => String).status_code.should eq(303)
      g = anon.get("/p/#{id}")
      g.status_code.should eq(410)
      g.body.should contain("This paste has expired.")
      g.body.should_not contain("expired by")
      g.body.should_not contain(">Home<")
    ensure
      Superconf.show_meta = true
    end
    # With show_meta back on the expired page names when and why, still without Home.
    g = anon.get("/p/#{id}")
    g.body.should contain("expired by root@example.com")
    g.body.should_not contain(">Home<")

    anon.get("/").body.should contain("clpaste #{Clpaste::VERSION}")
    begin
      Superconf.show_version = false
      anon.get("/").body.should_not contain("clpaste #{Clpaste::VERSION}")
    ensure
      Superconf.show_version = true
    end
  end

  it "accepts title-only pastes and keeps checked boxes on a form error" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    r = alice.multipart("/paste", {"text" => "\r\na\r\nb", "visibility" => "public", "pin" => ""})
    id = r.body.match!(/\/p\/([0-9-]+)/)[1]
    JSON.parse(HTTP::Client.get("#{base}/api/pastes/#{id}").body)["text"].should eq("\na\nb")
    r = alice.multipart("/paste", {"title" => "just a title", "text" => "", "visibility" => "public",
                                   "pin_enabled" => "", "ttl_hours" => "1"})
    r.status_code.should eq(200)
    r.body.should contain("/p/")
    e = alice.multipart("/paste", {"title" => "", "text" => "", "visibility" => "public",
                                   "pin_enabled" => "on", "pin" => "12", "cli_only" => "on", "log_ips" => "on"})
    e.status_code.should eq(400)
    e.body.should contain(%(id="cli_only" checked))
    e.body.should contain(%(id="log_ips" checked))
  end

  it "copes with malformed bodies and invalid UTF-8" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    broken = alice.req("POST", "/paste", "--x\r\nnot a header", HTTP::Headers{"Content-Type" => "multipart/form-data; boundary=x"})
    broken.status_code.should eq(400)
    alice.multipart("/paste", {"text" => "x", "visibility" => "public", "pin" => "12\xff4"}).status_code.should eq(400)
    r = alice.multipart("/paste", {"text" => "x", "visibility" => "public", "pin" => "", "ips" => ""}, {"a\xff.txt" => "data".to_slice})
    r.status_code.should eq(200)
    id = r.body.match!(/\/p\/([0-9-]+)/)[1]
    href = alice.get("/p/#{id}").body.match!(/href="(\/p\/[0-9]+\/f\/0\?t=[^"]+)"/)[1]
    alice.get(href).body.should eq("data")
    # Names that need care: as browsers send them, and as Crystal's client does.
    part = ->(filename : String) { %(--x\r\nContent-Disposition: form-data; name="files"; filename="#{filename}"\r\n\r\nd\r\n) }
    body = part.call("a;b.txt") + part.call("notes\\") + part.call(%(say \\"hi\\".txt)) + part.call("") +
           "--x\r\nContent-Disposition: form-data; name=\"text\"\r\n\r\nt\r\n--x--\r\n"
    r = alice.req("POST", "/api/pastes", body, HTTP::Headers{"Content-Type" => "multipart/form-data; boundary=x"})
    r.status_code.should eq(201)
    must(svc.meta_for(JSON.parse(r.body)["id"].as_s))[1].attachments.map(&.name).should eq(["a;b.txt", "notes\\", %(say "hi".txt)])
    alice.req("POST", "/api/pastes", "--x\r\nContent-Disposition: form-data; name=\r\n\r\nd\r\n--x--\r\n",
      HTTP::Headers{"Content-Type" => "multipart/form-data; boundary=x"}).status_code.should eq(400)
    alice.get("/view?id=%FF123456789").status_code.should eq(302)
  end

  it "rejects invalid numeric fields instead of weakening protections" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    fields = {"text" => "guarded", "visibility" => "public", "pin_enabled" => ""}
    {
      {"ttl_hours", "24h", "Expiry"},
      {"ttl_hours", "-1", "Expiry"},
      {"ttl_hours", "nan", "Expiry"},
      {"ttl_hours", "1e30", "Expiry"},
      {"delete_after_hours", "1e12", "Delete after"},
      {"max_views", "many", "Max views"},
      {"max_views", "1.5", "Max views"},
      {"max_failures", "x", "Max view failures"},
      {"delete_after_hours", "-2", "Delete after"},
    }.each do |field, value, label|
      res = alice.multipart("/paste", fields.merge({field => value}))
      res.status_code.should eq(400)
      res.body.should contain("#{label} must be")
    end
  end

  it "refuses an email restriction that could not be enforced" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    fields = {"text" => "x", "pin" => "", "emails" => "bob@example.com"}
    r = alice.multipart("/paste", fields.merge({"visibility" => "guests"}))
    r.status_code.should eq(400)
    r.body.should contain("email restriction needs")
    alice.multipart("/paste", fields.merge({"visibility" => "users"})).status_code.should eq(200)
  end

  it "does not count a prefetch as a view" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    r = alice.multipart("/paste", {"text" => "once", "visibility" => "public", "pin" => "", "max_views" => "1"})
    id = r.body.match!(/\/p\/([0-9-]+)/)[1]
    alice.get("/p/#{id}", HTTP::Headers{"Sec-Purpose" => "prefetch;prerender"}).status_code.should eq(403)
    alice.get("/p/#{id}").body.should contain("once")
  end

  it "shows text that starts with a blank line in full" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    r = alice.multipart("/paste", {"text" => "\nsecond", "visibility" => "public", "pin" => ""})
    id = r.body.match!(/\/p\/([0-9-]+)/)[1]
    alice.get("/p/#{id}").body.should contain(%(id="t">\n\nsecond</pre>)) # HTML drops the first one
    e = alice.multipart("/paste", {"text" => "\nsecond", "visibility" => "public", "pin" => "1"})
    e.body.should contain("\n\nsecond</textarea>")
  end

  it "requires POST for logout and rejects cross-site form posts" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    alice.login
    # A state-changing GET would be triggerable cross-site.
    alice.get("/logout").status_code.should eq(404)
    alice.get("/").body.should contain("alice@example.com")
    # A browser POST declaring a foreign origin is rejected (protects
    # basic-auth admins; cookie sessions are SameSite=Lax already).
    evil = alice.post("/paste", {"text" => "x", "visibility" => "public"}, HTTP::Headers{"Origin" => "https://evil.example"})
    evil.status_code.should eq(403)
    alice.post("/paste", {"text" => "x", "visibility" => "public"}, HTTP::Headers{"Origin" => "null"}).status_code.should eq(403)
    # Same-origin posts still work, and so do Origin-less clients (CLI).
    ok = alice.post("/logout", {} of String => String, HTTP::Headers{"Origin" => base})
    ok.status_code.should eq(302)
    alice.cookie.should be_nil
  end

  it "issues CLI tokens via the loopback-less code flow and serves the API" do
    idp.email = "alice@example.com"
    alice = Browser.new(base)
    verifier = Clpaste::Crypto.token(48)
    challenge = Clpaste::Crypto.sha256_b64url(verifier)
    # not logged in => redirected to login with next preserved
    r0 = alice.get("/cli/auth?port=0&state=xyz&challenge=#{challenge}")
    r0.status_code.should eq(302)
    r0.headers["Location"].should start_with("/login?next=")
    alice.login
    # GET only asks for consent; the code is minted by the POST.
    consent = alice.get("/cli/auth?port=0&state=xyz&challenge=#{challenge}")
    consent.status_code.should eq(200)
    consent.body.should contain("Authorize")
    consent.body.should contain(%(name="challenge" value="#{challenge}"))
    consent.body.should contain(%(action="/cli/auth?port=0&state=xyz&challenge=#{challenge}"))
    r1 = alice.post("/cli/auth", {"port" => "0", "state" => "xyz", "challenge" => challenge})
    r1.status_code.should eq(200)
    code = r1.body.match!(/user-select-all">([^<]+)</)[1].strip
    # loopback variant redirects to 127.0.0.1
    alice.get("/cli/auth?port=4567&state=xyz&challenge=#{challenge}").body.should contain("port 4567")
    r2 = alice.post("/cli/auth", {"port" => "4567", "state" => "xyz", "challenge" => challenge})
    r2.status_code.should eq(302)
    r2.headers["Location"].should start_with("http://127.0.0.1:4567/callback?code=")

    bad = HTTP::Client.post("#{base}/cli/token", body: {"code" => code, "verifier" => "wrong"}.to_json)
    bad.status_code.should eq(403)
    HTTP::Client.post("#{base}/cli/token", body: "{not json").status_code.should eq(400)
    HTTP::Client.post("#{base}/cli/token", body: "[]").status_code.should eq(400)
    big = HTTP::Client.post("#{base}/cli/token", body: {"code" => "x" * 70_000}.to_json)
    big.status_code.should eq(400)
    big.body.should contain("too large")
    # a failed exchange burns the code; take the one from the loopback redirect
    code = r2.headers["Location"].match!(/code=([^&]+)/)[1]
    tok = HTTP::Client.post("#{base}/cli/token", body: {"code" => code, "verifier" => verifier, "label" => "spec"}.to_json)
    tok.status_code.should eq(200)
    token = JSON.parse(tok.body)["token"].as_s
    # code is single-use
    HTTP::Client.post("#{base}/cli/token", body: {"code" => code, "verifier" => verifier}.to_json).status_code.should eq(403)

    auth = HTTP::Headers{"Authorization" => "Bearer #{token}", "X-Clpaste-Client" => "spec"}
    who = HTTP::Client.get("#{base}/api/whoami", headers: auth)
    JSON.parse(who.body)["email"].should eq("alice@example.com")
    HTTP::Client.get("#{base}/api/whoami").status_code.should eq(401)

    io = IO::Memory.new
    b = HTTP::FormData::Builder.new(io)
    {"text" => "from cli", "visibility" => "private", "pin" => "9999", "password" => "pw", "emails" => "bob@example.com", "max_views" => ""}.each { |k, v| b.field(k, v) }
    b.file("files", IO::Memory.new("bin".to_slice), HTTP::FormData::FileMetadata.new(filename: "x.bin"))
    b.finish
    h = auth.dup
    h["Content-Type"] = b.content_type
    cr = HTTP::Client.post("#{base}/api/pastes", headers: h, body: io.to_s)
    cr.status_code.should eq(201)
    j = JSON.parse(cr.body)
    j["pin"].should eq("9999")
    j["flags"].as_a.map(&.as_s).should contain("password")
    id = j["id"].as_s

    HTTP::Client.get("#{base}/api/pastes/#{id}").status_code.should eq(401)                # need login
    HTTP::Client.get("#{base}/api/pastes/#{id}", headers: auth).status_code.should eq(403) # alice not in email list
    idp.email = "bob@example.com"
    bob = Browser.new(base)
    bob.login
    r = bob.post("/cli/auth", {"port" => "0", "state" => "s", "challenge" => challenge})
    code = r.body.match!(/user-select-all">([^<]+)</)[1].strip
    btoken = JSON.parse(HTTP::Client.post("#{base}/cli/token", body: {"code" => code, "verifier" => verifier}.to_json).body)["token"].as_s
    bauth = HTTP::Headers{"Authorization" => "Bearer #{btoken}"}
    HTTP::Client.get("#{base}/api/pastes/#{id}", headers: bauth).status_code.should eq(428)
    HTTP::Client.get("#{base}/api/pastes/#{id}?pin=9999&password=pw", headers: bauth).status_code.should eq(428) # secrets travel in headers only
    bauth["X-Clpaste-Pin"] = "9999"
    HTTP::Client.get("#{base}/api/pastes/#{id}", headers: bauth).status_code.should eq(428)
    bauth["X-Clpaste-Password"] = "pw"
    ok = HTTP::Client.get("#{base}/api/pastes/#{Clpaste::Ids.format(id)}", headers: bauth)
    ok.status_code.should eq(200)
    oj = JSON.parse(ok.body)
    oj["text"].should eq("from cli")
    Base64.decode_string(oj["files"][0]["data"].as_s).should eq("bin")
    oj["message"].as_s.should contain("Unlimited views")

    HTTP::Client.delete("#{base}/api/token", headers: bauth).status_code.should eq(200)
    HTTP::Client.get("#{base}/api/whoami", headers: bauth).status_code.should eq(401)
  end

  it "grants admin via HTTP basic auth and challenges on admin pages" do
    Superconf.admin_password = "hunter2"
    anon = Browser.new(base)
    r = anon.get("/admin")
    r.status_code.should eq(401)
    r.headers["WWW-Authenticate"].should contain("Basic")
    anon.get("/pastes").status_code.should eq(302) # OIDC is configured: non-admin pages redirect to OIDC
    good = HTTP::Headers{"Authorization" => "Basic " + Base64.strict_encode("admin:hunter2")}
    bad = HTTP::Headers{"Authorization" => "Basic " + Base64.strict_encode("admin:nope")}
    anon.get("/admin", bad).status_code.should eq(401)
    anon.get("/admin", good).headers["Location"].should eq("/pastes")
    ok = anon.get("/pastes", good)
    ok.status_code.should eq(200)
    ok.body.should contain("All pastes on this server")
    anon.get("/", good).body.should contain("New paste")
    anon.get("/login?basic=1").status_code.should eq(401)
    anon.get("/login?basic=1&next=/admin", good).headers["Location"].should eq("/admin")
    who = HTTP::Client.get("#{base}/api/whoami", headers: good)
    JSON.parse(who.body)["admin"].should be_true
    JSON.parse(who.body)["email"].should eq("admin@local")
    Superconf.admin_password = ""
    anon.get("/admin", good).headers["Location"].should start_with("/login") # basic auth off again => OIDC redirect
  end

  it "stops checking basic-auth credentials after too many wrong ones" do
    Superconf.admin_password = "hunter2"
    good = HTTP::Headers{"Authorization" => "Basic " + Base64.strict_encode("admin:hunter2")}
    bad = HTTP::Headers{"Authorization" => "Basic " + Base64.strict_encode("admin:nope")}
    whoami = ->(auth : HTTP::Headers) { HTTP::Client.get("#{base}/api/whoami", headers: auth).status_code }
    whoami.call(good).should eq(200)
    used = 1 # by the wrong password in the example above
    Superconf.rate_limit = used + 2
    2.times { whoami.call(bad).should eq(401) }
    whoami.call(good).should eq(401)
    Superconf.rate_limit = 1000
    whoami.call(good).should eq(200)
  ensure
    Superconf.rate_limit = 1000
    Superconf.admin_password = ""
  end

  it "answers a refused upload only once it is sent" do
    # The client writes everything before reading; the answer must not
    # close the connection on it.
    TCPSocket.open("127.0.0.1", port) do |sock|
      sock << "POST /api/pastes HTTP/1.1\r\nHost: x\r\nContent-Length: 5000000\r\n\r\n"
      50.times { sock.write Bytes.new(100_000); sock.flush; Fiber.yield }
      HTTP::Client::Response.from_io(sock).status_code.should eq(401)
    end
  end

  it "rate limits gate attempts" do
    Superconf.rate_limit = 3
    anon = Browser.new(base)
    3.times { anon.post("/p/1234567890", {"pin" => "1"}) }
    anon.post("/p/1234567890", {"pin" => "1"}).status_code.should eq(429)
    Superconf.rate_limit = 1000
    anon.post("/p/1234567890", {"pin" => "1" * 70_000}).status_code.should eq(400) # far beyond any PIN
  end

  it "lets anyone create public pastes in unprotected mode while the list stays admin-only" do
    Superconf.unprotected = true
    Superconf.admin_password = "hunter2"
    anon = Browser.new(base)
    begin
      form = anon.get("/")
      form.status_code.should eq(200)
      form.body.should contain("Create paste")
      form.body.should_not contain(%(id="vis_private"))
      form.body.should_not contain(%(name="author_view"))
      # Private/team settings sent anyway are ignored: the paste comes out public and team-less.
      r = anon.multipart("/paste", {"text" => "open", "visibility" => "private", "team_meta" => "true", "pin" => "", "max_views" => "5"})
      r.status_code.should eq(200)
      r.body.should contain("Access:   guests")
      id = must(r.body.match(/\/p\/(\d{3}-\d{3}-\d{3})/))[1]
      anon.get("/p/#{id}").body.should contain("open")
      api = HTTP::Client.post("#{base}/api/pastes", headers: HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"}, body: "text=viaapi&visibility=private")
      api.status_code.should eq(201)
      JSON.parse(api.body)["flags"].as_a.map(&.as_s).should contain("guests")
      # ...but a restriction to certain people is refused rather than dropped.
      HTTP::Client.post("#{base}/api/pastes", headers: HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded"},
        body: "text=x&visibility=users&emails=bob@example.com").status_code.should eq(400)
      anon.get("/pastes").headers["Location"].should start_with("/login")
      anon.get("/admin").status_code.should eq(401)
      good = HTTP::Headers{"Authorization" => "Basic " + Base64.strict_encode("admin:hunter2")}
      anon.get("/pastes", good).body.should contain("guest")
      # ...but admins may still set the team options.
      apiadmin = HTTP::Client.post("#{base}/api/pastes",
        headers: HTTP::Headers{"Content-Type" => "application/x-www-form-urlencoded", "Authorization" => good["Authorization"]},
        body: "text=adminpaste&team_meta=true")
      JSON.parse(apiadmin.body)["flags"].as_a.map(&.as_s).should contain("team-meta")
      # A signed-in non-admin user is not enough for the list in this mode.
      idp.email = "carol@example.com"
      idp.groups = [] of String
      user2 = Browser.new(base)
      user2.login
      user2.get("/pastes").status_code.should eq(403)
    ensure
      Superconf.unprotected = false
      Superconf.admin_password = ""
    end
  end

  it "makes admins by email domain and turns everyone else into plain users" do
    Superconf.admin_domains = "Example.ORG, @corp.example"
    idp.groups = [] of String
    idp.email = "dave@example.org"
    root = Browser.new(base)
    begin
      root.login
      root.get("/pastes").body.should contain("All pastes on this server")
      # Taken off the list, the open session loses the role; back on, it returns.
      Superconf.admin_claim = ""
      Superconf.admin_domains = "corp.example"
      root.get("/pastes").status_code.should eq(403)
      Superconf.admin_domains = "Example.ORG, @corp.example"
      Superconf.admin_claim = "groups=clpaste-admins"
      root.get("/pastes").status_code.should eq(200)
      # Same domain rule for the CLI token path.
      idp.email = "erin@corp.example"
      Browser.new(base).login.headers["Set-Cookie"].should_not be_nil
      idp.email = "carol@example.com"
      user = Browser.new(base)
      user.login
      form = user.get("/")
      form.status_code.should eq(200)
      form.body.should contain("Create paste")
      form.body.should contain(%(id="vis_users")) # visibility still theirs to choose
      form.body.should_not contain(%(name="author_view"))
      form.body.should_not contain(%(href="/pastes"))
      r = user.multipart("/paste", {"text" => "plain", "visibility" => "private", "team_meta" => "true", "pin" => "", "max_views" => "0"})
      r.status_code.should eq(200)
      r.body.should_not contain(%(href="/pastes"))
      id = must(r.body.match(/\/p\/(\d{3}-\d{3}-\d{3})/))[1]
      user.get("/pastes").status_code.should eq(403)
      user.get("/pastes/#{id}").status_code.should eq(403)
      user.get("/pastes/#{id}/view").status_code.should eq(403)
      user.post("/pastes/#{id}/expire", {} of String => String).status_code.should eq(403)
      user.get("/p/#{id}").body.should contain("plain") # retrieves like any visitor
      det = root.get("/pastes/#{id}")
      det.body.should contain("carol@example.com")
      # Team flags sent by the form were dropped: plain users can't set them.
      det.body.should contain("Users can</th><td>nothing</td>")
      meta = must(svc.meta_for(must(Clpaste::Ids.normalize(id))))[1]
      meta.team_meta?.should be_false
      # In-domain admins keep the team options, in the form and on create.
      root.get("/").body.should contain(%(name="author_view"))
      r2 = root.multipart("/paste", {"text" => "shared", "visibility" => "users", "team_meta" => "on", "pin" => "", "max_views" => "", "ttl_hours" => "",
                                     "emails" => "bob eve@other.example"})
      id2 = must(r2.body.match(/\/p\/(\d{3}-\d{3}-\d{3})/))[1]
      meta2 = must(svc.meta_for(must(Clpaste::Ids.normalize(id2))))[1]
      meta2.team_meta?.should be_true
      # A bare account name is completed with the first admin domain.
      meta2.emails.should eq(["bob@example.org", "eve@other.example"])
    ensure
      Superconf.admin_domains = ""
    end
  end

  it "rate limits non-admin retrieval attempts so IDs cannot be scanned" do
    b = Browser.new(base)
    begin
      Superconf.rate_limit = 3
      (1..5).map { b.get("/p/000000002").status_code }.last.should eq(429)
      r = b.get("/p/000000002")
      r.status_code.should eq(429)
      r.body.should contain("Slow down")
      # Admins are exempt: same IP, same minute, still served.
      idp.email = "root@example.com"
      idp.groups = ["clpaste-admins"]
      root = Browser.new(base)
      root.login
      root.get("/p/000000002").status_code.should eq(404)
    ensure
      Superconf.rate_limit = 1000
      idp.groups = [] of String
    end
  end

  it "accepts a login callback only in the browser that started the login" do
    attacker = Browser.new(base)
    to_idp = attacker.get("/login").headers["Location"]
    callback = URI.parse(HTTP::Client.get(to_idp).headers["Location"]).request_target
    victim = Browser.new(base)
    victim.get(callback).status_code.should eq(400)
    victim.cookie.should be_nil
    # A login already under way in the victim's browser does not help.
    callback = URI.parse(HTTP::Client.get(attacker.get("/login").headers["Location"]).headers["Location"]).request_target
    victim.get("/login")
    victim.get(callback).status_code.should eq(400)
    victim.login.status_code.should eq(302)
  end

  it "lets logins in several tabs finish in any order" do
    b = Browser.new(base)
    targets = (1..2).map { b.get("/login").headers["Location"] }
    callbacks = targets.map { |to_idp| {to_idp, URI.parse(HTTP::Client.get(to_idp).headers["Location"]).request_target} }
    callbacks.each do |to_idp, callback|
      HTTP::Client.get(to_idp) # the fake provider only knows the latest nonce
      b.get(callback).status_code.should eq(302)
    end
  end

  it "accepts same-origin posts on base_url's host and on the one requested" do
    Superconf.base_url = "https://Paste.example.com"
    b = Browser.new(base)
    {"https://paste.example.com" => 302, base => 302, "https://evil.example" => 403}.each do |origin, status|
      b.post("/logout", {} of String => String, HTTP::Headers{"Origin" => origin}).status_code.should eq(status)
    end
  ensure
    Superconf.base_url = ""
  end

  it "starts the login on base_url's host, where the callback arrives" do
    Superconf.base_url = "https://paste.example.com"
    r = Browser.new(base).get("/login?next=/pastes")
    r.headers["Location"].should eq("https://paste.example.com/login?canonical=1&next=%2Fpastes")
    r = Browser.new(base).get("/login?canonical=1")
    r.headers["Location"].should start_with(idp.issuer)
    r.headers["Set-Cookie"].downcase.should contain("secure")
  ensure
    Superconf.base_url = ""
  end

  it "answers 502 when the identity provider cannot be reached" do
    dead = Clpaste::OIDC.new("http://127.0.0.1:1", "cid", "sec", "openid", "basic")
    s2 = Clpaste::Server.new(svc, Clpaste::Views.new(""), dead, repo)
    h2 = s2.bind("127.0.0.1", 0)
    spawn { h2.listen }
    r = HTTP::Client.get("http://127.0.0.1:#{h2.addresses.first.as(Socket::IPAddress).port}/login")
    r.status_code.should eq(502)
    r.body.should contain("identity provider could not be reached")
    h2.close
  end

  it "shuts down" do
    http.close
    idp.close
  end
end
