require "compress/gzip"
require "crinja"

module Clpaste
  # Template rendering. Built-in templates and static assets are compiled
  # into the binary; `theme_dir` may override any of them at runtime.
  class Views
    # Compiled in; `builtin/<name>` aliases are added at runtime (see below).
    {% begin %}
      BUILTIN_TEMPLATES = {
        {% for name in %w[layout.html index.html created.html share_box.html gate.html
                         paste.html message.html list.html detail.html login.html cli_consent.html cli_code.html] %}
          {{ name }} => {{ read_file("#{__DIR__}/../../templates/#{name.id}") }},
        {% end %}
      }
    {% end %}

    BUILTIN_STATIC = {
      "bootstrap.min.css" => {{ read_file("#{__DIR__}/../../assets/bootstrap.min.css") }},
      "app.css"           => {{ read_file("#{__DIR__}/../../assets/app.css") }},
    }

    getter env : Crinja
    @theme_dir : String?

    def initialize(theme_dir : String)
      @theme_dir = theme_dir.presence
      loaders = [] of Crinja::Loader
      if d = @theme_dir
        raise "theme_dir #{d} does not exist" unless Dir.exists?(d)
        loaders << Crinja::Loader::FileSystemLoader.new(d)
      end
      # Built-ins are also addressable as builtin/<name>, so a theme template
      # that shadows a name can still build on the stock one, e.g.
      # {% extends "builtin/layout.html" %} overriding a block or two.
      builtins = BUILTIN_TEMPLATES.dup
      BUILTIN_TEMPLATES.each { |name, source| builtins["builtin/#{name}"] = source }
      loaders << Crinja::Loader::HashLoader.new(builtins)
      @env = Crinja.new
      @env.loader = Crinja::Loader::ChoiceLoader.new(loaders)
      @env.config.autoescape = true
    end

    def render(name : String, vars) : String
      @env.get_template(name).render(vars)
    end

    # Returns {content, content_type} or nil.
    def static(name : String) : {String, String}?
      return if name.includes?("..") || name.includes?('/')
      if d = @theme_dir
        p = File.join(d, "static", name)
        return {File.read(p), mime(name)} if File.file?(p)
      end
      BUILTIN_STATIC[name]?.try { |content| {content, mime(name)} }
    end

    @gzipped = {} of String => {String, Bytes} # name => {source, compressed}

    # Compressed form of static file *name* with the given *content*, nil for
    # types that gain nothing. Redone when a theme file changes.
    def gzipped(name : String, content : String) : Bytes?
      return unless File.extname(name).in?(".css", ".js", ".svg")
      if (hit = @gzipped[name]?) && hit[0] == content
        return hit[1]
      end
      io = IO::Memory.new
      Compress::Gzip::Writer.open(io, level: Compress::Deflate::BEST_COMPRESSION, &.print(content))
      @gzipped[name] = {content, io.to_slice}
      io.to_slice
    end

    private def mime(name : String) : String
      case File.extname(name)
      when ".css" then "text/css; charset=utf-8"
      when ".js"  then "application/javascript"
      when ".png" then "image/png"
      when ".svg" then "image/svg+xml"
      when ".ico" then "image/x-icon"
      else             "application/octet-stream"
      end
    end
  end
end
