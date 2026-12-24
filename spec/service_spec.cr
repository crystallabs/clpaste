require "./spec_helper"

describe Clpaste::Service do
  alice = ident("alice@example.com")
  bob = ident("bob@example.com")
  root = ident("root@example.com", admin: true)

  it "restricts admins-only pastes to admins and maps legacy visibility values" do
    svc = Clpaste::Service.new(fresh_repo("aud"), MASTER)
    c = svc.create(input("top", visibility: "admins"), alice, sreq(alice))
    c.meta.audience.should eq("admins")
    expect_error("need_login") { svc.retrieve(c.id, sreq(nil), false) }
    expect_error("not_allowed") { svc.retrieve(c.id, sreq(bob), false) }
    svc.retrieve(c.id, sreq(root), false).body.text.should eq("top")
    # Legacy values still parse: public -> guests, private -> users.
    legacy = svc.create(input("old", visibility: "public"), alice, sreq(alice))
    legacy.meta.audience.should eq("guests")
    legacy.meta.flags.first.should eq("guests")
    Clpaste::Meta.audience("private").should eq("users")
    expect_error("invalid") { svc.create(input("x", visibility: "everyone"), alice, sreq(alice)) }
  end

  it "creates and retrieves a private paste, counting views and expireing" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    c = svc.create(input("hi", max_views: 2, title: "T"), alice, sreq(alice))
    c.id.size.should eq(9)
    c.meta.flags.should contain("views:2")

    expect_error("need_login") { svc.retrieve(c.id, sreq(nil), false) }
    r = svc.retrieve(c.id, sreq(bob), false)
    r.body.text.should eq("hi")
    r.expired_now.should be_false
    r.meta.remaining_views.should eq(1)
    Clpaste::Service.status_message(r.meta, false).should contain("1 of 2 views remaining")

    r2 = svc.retrieve(c.id, sreq(bob), false)
    r2.expired_now.should be_true
    expect_error("expired") { svc.retrieve(c.id, sreq(bob), false) }

    row, meta = must(svc.meta_for(c.id))
    row.state.should eq("expired")
    svc.repo.get_body(c.id).should be_nil
    meta.expired?.should be_true
    meta.expiry_reason.should eq("view limit reached")
    meta.creator.should eq("alice@example.com")
    meta.key_wrap.should eq("") # residual only
    meta.views.should eq(2)     # usage survives expiry
    meta.max_views.should eq(2)
    meta.title.should eq("T")

    actions = svc.repo.log_for(c.id).map(&.action)
    actions.should eq(["created", "denied", "view", "view", "expired", "denied"])
    svc.repo.log_for(c.id).compact_map(&.ip).should be_empty # log_ips off
  end

  it "enforces email allowlists, IP lists and cli-only" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    c = svc.create(input(emails: ["bob@example.com"], ips: ["10.0.0.0/8"], cli_only: true), alice, sreq(alice))
    expect_error("cli_only") { svc.retrieve(c.id, sreq(bob), false) }
    expect_error("ip_blocked") { svc.retrieve(c.id, sreq(bob, ip: "8.8.8.8", cli: true), false) }
    expect_error("not_allowed") { svc.retrieve(c.id, sreq(alice, cli: true), false) }
    svc.retrieve(c.id, sreq(bob, cli: true), false).body.text.should eq("hello")
  end

  it "gates on PIN and password, expires after max failures, and hides password pastes from admin" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    c = svc.create(input(visibility: "public", pin: "1234", password: "s3cret", max_failures: 3), alice, sreq(alice))
    expect_error("need_pin") { svc.retrieve(c.id, sreq(nil), false) }
    expect_error("need_password") { svc.retrieve(c.id, sreq(nil, pin: "1234"), false) }
    expect_error("bad_pin") { svc.retrieve(c.id, sreq(nil, pin: "0000", password: "s3cret"), false) }
    expect_error("bad_password") { svc.retrieve(c.id, sreq(nil, pin: "1234", password: "nope"), false) }
    # admin cannot open without password
    expect_error("need_password") { svc.view_uncounted(c.id, sreq(root), "admin_view", false) }
    expect_error("bad_password") { svc.view_uncounted(c.id, sreq(root, password: "x"), "admin_view", false) }
    svc.repo.log_for(c.id).last.detail.should eq("bad_password (peek)")
    # correct secrets reset the counter
    svc.retrieve(c.id, sreq(nil, pin: "1234", password: "s3cret"), false).body.text.should eq("hello")
    expect_error("bad_pin") { svc.retrieve(c.id, sreq(nil, pin: "1", password: "s3cret"), false) }
    expect_error("bad_pin") { svc.retrieve(c.id, sreq(nil, pin: "2", password: "s3cret"), false) }
    expect_error("expired") { svc.retrieve(c.id, sreq(nil, pin: "3", password: "s3cret"), false) }
    expect_error("expired") { svc.retrieve(c.id, sreq(nil, pin: "1234", password: "s3cret"), false) }
    must(svc.meta_for(c.id))[1].expiry_reason.should eq("too many failed attempts")
  end

  it "counts failures per IP only when IP logging is on" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    a = svc.create(input(visibility: "public", pin: "1234", max_failures: 2, log_ips: false), alice, sreq(alice))
    expect_error("bad_pin") { svc.retrieve(a.id, sreq(nil, ip: "1.1.1.1", pin: "0"), false) }
    expect_error("expired") { svc.retrieve(a.id, sreq(nil, ip: "2.2.2.2", pin: "0"), false) }

    b = svc.create(input(visibility: "public", pin: "1234", max_failures: 2, log_ips: true), alice, sreq(alice))
    expect_error("bad_pin") { svc.retrieve(b.id, sreq(nil, ip: "1.1.1.1", pin: "0"), false) }
    expect_error("bad_pin") { svc.retrieve(b.id, sreq(nil, ip: "2.2.2.2", pin: "0"), false) }
    expect_error("expired") { svc.retrieve(b.id, sreq(nil, ip: "1.1.1.1", pin: "0"), false) }
    svc.repo.log_for(b.id).compact_map(&.ip).should contain("1.1.1.1")

    # Addresses in one IPv6 /64 are one client.
    d = svc.create(input(visibility: "public", pin: "1234", max_failures: 2, log_ips: true), alice, sreq(alice))
    expect_error("bad_pin") { svc.retrieve(d.id, sreq(nil, ip: "2001:db8::1", pin: "0"), false) }
    expect_error("bad_pin") { svc.retrieve(d.id, sreq(nil, ip: "2001:db8:0:1::1", pin: "0"), false) }
    expect_error("expired") { svc.retrieve(d.id, sreq(nil, ip: "2001:db8::2", pin: "0"), false) }
  end

  it "peek views are uncounted but logged; expiry expires via sweep" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    c = svc.create(input(max_views: 1, ttl_hours: 0.0), alice, sreq(alice))
    c.meta.expires_at.should be_nil
    r = svc.view_uncounted(c.id, sreq(bob), "user_view", false)
    r.counted.should be_false
    must(svc.meta_for(c.id))[1].views.should eq(0)
    svc.repo.log_for(c.id).map(&.action).should eq(["created", "user_view"])

    e = svc.create(input(ttl_hours: 0.0001), alice, sreq(alice))
    sleep 0.5.seconds
    svc.sweep
    must(svc.meta_for(e.id))[0].state.should eq("expired")
    svc.repo.log_for(e.id).last.detail.should eq("time limit reached")
    expect_error("expired") { svc.retrieve(e.id, sreq(alice), false) }
  end

  it "round-trips attachments and issues tickets" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    data = Random::Secure.random_bytes(5000)
    files = [Clpaste::Attachment.new("a.bin", "application/octet-stream", data)]
    c = svc.create(input("words", files: files, visibility: "public"), alice, sreq(alice))
    c.meta.attachments.first.size.should eq(5000)
    r = svc.retrieve(c.id, sreq(nil), true)
    r.body.files.first.data.should eq(data)
    t = must(r.ticket)
    must(svc.ticket(t, c.id)).files.first.name.should eq("a.bin")
    must(svc.ticket(t, c.id)).text.should be_empty
    svc.ticket(t, "0000000000").should be_nil
    # Tickets for the same paste share one body in memory.
    svc.view_uncounted(c.id, sreq(alice), "user_view", true)
    svc.ticket_cache_bytes.should eq(5000)
  end

  it "drops download links on manual expiry and deletion" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    files = [Clpaste::Attachment.new("a.bin", "application/octet-stream", Bytes.new(10))]
    2.times do |i|
      c = svc.create(input("", files: files, visibility: "public"), alice, sreq(alice))
      t = must(svc.retrieve(c.id, sreq(nil), true).ticket)
      i == 0 ? svc.expire(c.id, "spec", sreq(alice)) : svc.delete(c.id)
      svc.ticket(t, c.id).should be_nil
      svc.ticket_cache_bytes.should eq(0)
    end
  end

  it "caps the memory held for download links" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    Superconf.ticket_cache_size = 12_000
    ids = (1..3).map do |i|
      files = [Clpaste::Attachment.new("#{i}.bin", "application/octet-stream", Bytes.new(5000))]
      svc.create(input("", files: files, visibility: "public"), alice, sreq(alice)).id
    end
    tickets = ids.map { |id| must(svc.retrieve(id, sreq(nil), true).ticket) }
    svc.ticket_cache_bytes.should eq(10_000)
    svc.ticket(tickets[0], ids[0]).should be_nil # evicted to make room for the third
    must(svc.ticket(tickets[1], ids[1])).files.first.name.should eq("2.bin")
    must(svc.ticket(tickets[2], ids[2])).files.first.name.should eq("3.bin")
  ensure
    Superconf.ticket_cache_size = 256_i64 * 1024 * 1024
  end

  it "deletes every trace per the deletion rule" do
    svc = Clpaste::Service.new(fresh_repo("del"), MASTER)

    # 0 h after last retrieval: gone the moment it is retrieved.
    a = svc.create(input("burn", visibility: "public", delete_after_hours: 0.0, delete_on_retrieval: true), alice, sreq(alice))
    a.meta.delete_desc.should eq("immediately after last view")
    svc.retrieve(a.id, sreq(nil), false).body.text.should eq("burn")
    svc.meta_for(a.id).should be_nil
    svc.repo.log_for(a.id).should be_empty
    expect_error("not_found") { svc.retrieve(a.id, sreq(nil), false) }

    # N h after last retrieval: each successful retrieval restarts the timer.
    b = svc.create(input("later", visibility: "public", delete_after_hours: 1.0, delete_on_retrieval: true), alice, sreq(alice))
    must(svc.meta_for(b.id))[1].delete_at.should be_nil # not armed until retrieved
    svc.retrieve(b.id, sreq(nil), false)
    first = must(must(svc.meta_for(b.id))[1].delete_at)
    (first - Time.utc).should be_close(1.hour, 5.seconds)
    svc.retrieve(b.id, sreq(nil), false)
    must(must(svc.meta_for(b.id))[1].delete_at).should be >= first
    svc.sweep
    svc.meta_for(b.id).should_not be_nil # not due yet

    # 0 h after expiry: the record disappears as the paste expires.
    c = svc.create(input("gone", delete_after_hours: 0.0), alice, sreq(alice))
    svc.expire(c.id, "expired by spec", sreq(alice))
    svc.meta_for(c.id).should be_nil
    svc.repo.log_for(c.id).should be_empty

    # N h after expiry: armed when the view limit expires it, swept when due.
    d = svc.create(input("keep", visibility: "public", max_views: 1, delete_after_hours: 2.0), alice, sreq(alice))
    d.meta.delete_desc.should eq("2 h after expiry")
    svc.retrieve(d.id, sreq(nil), false).expired_now.should be_true
    row, meta = must(svc.meta_for(d.id))
    row.state.should eq("expired")
    (must(meta.delete_at) - Time.utc).should be_close(2.hours, 5.seconds)
    svc.sweep
    svc.meta_for(d.id).should_not be_nil

    # No deletion rule: expiry leaves the residual record alone.
    e = svc.create(input("stay"), alice, sreq(alice))
    svc.expire(e.id, "expired by spec", sreq(alice))
    svc.sweep
    must(svc.meta_for(e.id))[0].state.should eq("expired")

    # The sweep finds due pastes through the delete_at column; a deadline
    # that is only inside the metadata (pre-column rows) is backfilled.
    svc.repo.deletable_ids(Time.utc + 3.hours).sort.should eq([b.id, d.id].sort)
    svc.repo.db.exec "UPDATE pastes SET delete_at = NULL"
    svc.repo.deletable_ids(Time.utc + 3.hours).should be_empty
    svc.backfill_delete_at!
    svc.repo.deletable_ids(Time.utc + 3.hours).sort.should eq([b.id, d.id].sort)
    svc.repo.set_delete_at(d.id, Time.utc)
    svc.sweep
    svc.meta_for(d.id).should be_nil
    svc.meta_for(b.id).should_not be_nil
  end

  it "does not serve a paste whose deletion is due but not yet swept" do
    svc = Clpaste::Service.new(fresh_repo("due"), MASTER)
    c = svc.create(input("late", visibility: "public", delete_after_hours: 0.0001, delete_on_retrieval: true), alice, sreq(alice))
    svc.retrieve(c.id, sreq(nil), false).body.text.should eq("late")
    sleep 0.5.seconds
    svc.list_all.should be_empty
    expect_error("not_found") { svc.retrieve(c.id, sreq(nil), false) }
    svc.meta_for(c.id).should be_nil
    svc.repo.log_for(c.id).should be_empty
  end

  it "lists the pastes it can read when others were sealed with another key" do
    repo = fresh_repo("keys")
    Clpaste::Service.new(repo, Clpaste::Crypto.random_key).create(input("lost"), alice, sreq(alice))
    svc = Clpaste::Service.new(repo, MASTER)
    c = svc.create(input("kept"), alice, sreq(alice))
    svc.list_all.map(&.[0].id).should eq([c.id])
  end

  it "expires pastes stored with an absurd deletion delay" do
    svc = Clpaste::Service.new(fresh_repo("huge"), MASTER)
    c = svc.create(input("x", visibility: "public", max_views: 1, delete_after_hours: 1e12), alice, sreq(alice))
    svc.retrieve(c.id, sreq(nil), false).expired_now.should be_true
    must(svc.meta_for(c.id))[0].state.should eq("expired")
  end

  it "reports a taken paste ID without touching the existing paste" do
    repo = fresh_repo("dup")
    repo.insert_paste("123456789", nil, "m1".to_slice, "b1".to_slice).should be_true
    repo.insert_paste("123456789", nil, "m2".to_slice, "b2".to_slice).should be_false
    repo.get_body("123456789").should eq("b1".to_slice)
  end

  it "leaves nothing of a deleted paste in the SQLite files" do
    repo = fresh_repo("trace")
    next if repo.pg?
    svc = Clpaste::Service.new(repo, MASTER)
    # Metadata and body both beyond one page.
    c = svc.create(input(Random::Secure.hex(20_000), title: Random::Secure.hex(5_000)), alice, sreq(alice))
    # Samples from all over: any one may straddle a page boundary.
    samples = {must(repo.get_paste(c.id)).meta, must(repo.get_body(c.id))}.map do |blob|
      (0..blob.size - 64).step(500).map { |pos| String.new(blob[pos, 64]) }.to_a
    end
    path = repo.url.lchop("sqlite3://")
    traces = -> do
      data = {path, "#{path}-wal"}.join { |file| File.exists?(file) ? File.read(file) : "" }
      samples.map(&.count { |sample| data.includes?(sample) })
    end
    traces.call.each(&.should(be > 5))
    svc.delete(c.id)
    svc.sweep
    traces.call.should eq({0, 0})
  end

  it "sets busy_timeout on every SQLite connection" do
    repo = fresh_repo("busy")
    next if repo.pg?
    repo.db.using_connection do |one|
      repo.db.using_connection do |two|
        {one, two}.each(&.scalar("PRAGMA busy_timeout").should(eq(5000)))
      end
    end
  end

  it "adds the delete_at column to databases from before it existed" do
    repo = fresh_repo("old")
    repo.needs_delete_at_backfill?.should be_false
    repo.db.exec "DROP INDEX pastes_delete"
    repo.db.exec "ALTER TABLE pastes DROP COLUMN delete_at"
    repo.close
    Clpaste::Repo.new(repo.url).needs_delete_at_backfill?.should be_true
    Clpaste::Repo.new(repo.url).needs_delete_at_backfill?.should be_false
  end

  it "validates input" do
    svc = Clpaste::Service.new(fresh_repo("svc"), MASTER)
    expect_error("invalid") { svc.create(input(""), alice, sreq(alice)) }
    expect_error("invalid") { svc.create(input(pin: "12"), alice, sreq(alice)) }
    expect_error("invalid") { svc.create(input(emails: ["nope"]), alice, sreq(alice)) }
    [" pw", "pw ", "p\nw"].each { |bad| expect_error("invalid") { svc.create(input(password: bad), alice, sreq(alice)) } }
    svc.create(input(password: "p w é"), alice, sreq(alice)).meta.password?.should be_true
    expect_error("invalid") { svc.create(input(ips: ["1.2.3.4/99"]), alice, sreq(alice)) }
    Superconf.max_attachment_size = 10
    big = [Clpaste::Attachment.new("big.bin", "application/octet-stream", Bytes.new(11))]
    expect_error("invalid") { svc.create(input("", files: big), alice, sreq(alice)) }
    Superconf.max_attachment_size = 100_i64 * 1024 * 1024
  end
end
