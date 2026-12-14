# Ruby / Ruby on Rails

Scope: Ruby 3.2+ and Rails 7.1+ server code. Read TL;DR first; Brakeman warning names are under "What scanners flag".

## TL;DR rules

- **RB-01** Permit params explicitly: `params.expect(user: [:name, :email])` (Rails 8) or `params.require(:user).permit(:name, :email)`. Never call `permit!`, and never permit `:role`, `:admin`, `:user_id` or `:account_id` from user input. `CWE-915 · ASVS 5.0 V15.3.3 · OWASP A01:2025`
- **RB-02** In ActiveRecord, use hash conditions (`where(email: e)`) or placeholders (`where("email = ?", e)`). Never interpolate `#{}` into SQL strings, including in `order`, `pluck`, `select`, `group`, `joins`, `from`, `lock`, `find_by_sql`, `exists?`, `update_all` and `delete_all`. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **RB-03** Map sort columns and directions through an allow-list hash. Never wrap user input in `Arel.sql`. `CWE-89`
- **RB-04** Scope every lookup to the current principal: `current_user.projects.find(params[:id])`, not `Project.find(params[:id])`. `CWE-639 · ASVS 5.0 V8.2.2`
- **RB-05** Let ERB escape output. Don't call `html_safe`, `raw` or `<%== %>` on user data. If you need rich HTML, use `sanitize(html, tags: %w[b i a p], attributes: %w[href])`. `CWE-79 · ASVS 5.0 V1.2.1, V3.2.2`
- **RB-06** Never `send`/`public_send`/`constantize`/`const_get`/`method` on user input. Map strings to methods or classes through a frozen allow-list hash. `CWE-470 · ASVS 5.0 V1.3.2`
- **RB-07** Parse YAML with `YAML.safe_load(s, permitted_classes: [], aliases: false)` and JSON with `JSON.parse`. Never use `YAML.unsafe_load`, `Marshal.load`, `JSON.load` or `Oj.load` (object mode) on untrusted data. `CWE-502 · ASVS 5.0 V1.5.2 · OWASP A08:2025`
- **RB-08** Run processes with the multi-argument form: `system("convert", "--", src, dst)`, `Open3.capture3("git", "log", "--", ref)`, `IO.popen(["cmd", arg])`. Never pass interpolated strings to backticks, `%x{}`, `system(str)`, `exec(str)`, `spawn(str)` or `Kernel#open`. `CWE-78 · ASVS 5.0 V1.2.5`
- **RB-09** Read files with `File.open`/`File.read`, never `Kernel#open`/`URI.open` on user input. Build paths with `File.expand_path` + a prefix check, or use `ActiveStorage`. `CWE-22 · CWE-78 · ASVS 5.0 V5.3.2`
- **RB-10** Redirect only to internal paths or allow-listed hosts. Keep `raise_on_open_redirects = true` and don't pass `allow_other_host: true` with user data. `CWE-601 · ASVS 5.0 V3.7.2`
- **RB-11** Keep `protect_from_forgery with: :exception` (the default) for cookie-authenticated controllers. Use `config.force_ssl = true`. `CWE-352 · ASVS 5.0 V3.5.1`
- **RB-12** Passwords: `has_secure_password` (bcrypt) or Devise; tokens: `SecureRandom.urlsafe_base64(32)`; compare secrets with `ActiveSupport::SecurityUtils.secure_compare`. `CWE-916 · CWE-338 · ASVS 5.0 V11.4.2, V11.5.1`
- **RB-13** Anchor validation regexes with `\A` and `\z`, not `^`/`$` (Ruby's `^`/`$` are line anchors). `CWE-625 · ASVS 5.0 V2.2.1`
- **RB-14** Never `render` a template path, `render inline:` or `ERB.new` built from user input. `CWE-1336 · ASVS 5.0 V1.3.7`
- **RB-15** Run `brakeman --exit-on-warn` and `bundle audit check --update` in CI. Keep `Gemfile.lock` committed. `CWE-1395 · ASVS 5.0 V15.2.1 · OWASP A03:2025`

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `User.where("name = '#{n}'")` | `User.where(name: n)` / `User.where("name = ?", n)` | SQLi · CWE-89 |
| `User.where("name LIKE '%#{q}%'")` | `User.where("name LIKE ?", "%#{User.sanitize_sql_like(q)}%")` | CWE-89 |
| `order(params[:sort])`, `order(Arel.sql(params[:s]))` | `order(SORTS.fetch(params[:sort], :created_at) => DIRS.fetch(params[:dir], :desc))` | CWE-89 |
| `pluck(params[:col])`, `select("#{f}")` | `pluck(*ALLOWED_COLS.slice(...))` from an allow-list | CWE-89 |
| `find_by_sql("... #{x}")` | `find_by_sql(["... WHERE id = ?", x])` | CWE-89 |
| `User.exists?(params[:id])` with a non-scalar | `User.exists?(id: params[:id].to_i)` | Hash/array injection · CWE-89 |
| `Project.find(params[:id])` | `current_user.projects.find(params[:id])` | IDOR · CWE-639 |
| `User.new(params[:user])`, `.permit!` | `User.new(user_params)` with explicit `permit`/`expect` | CWE-915 |
| `<%= raw @comment.body %>`, `.html_safe` | `<%= @comment.body %>`, `<%= sanitize @comment.body %>` | XSS · CWE-79 |
| `link_to "x", params[:url]` | Validate scheme is `http`/`https` before rendering | `javascript:` URL XSS · CWE-79 |
| `obj.send(params[:m])` | `ACTIONS = {"archive" => :archive!}.freeze; obj.public_send(ACTIONS.fetch(m))` | CWE-470 |
| `params[:type].constantize` | `{"Post"=>Post, "Page"=>Page}.fetch(params[:type])` | Unsafe reflection · CWE-470 |
| `YAML.load(input)` (Psych < 4), `YAML.unsafe_load` | `YAML.safe_load(input, permitted_classes: [Date], aliases: false)` | CWE-502 |
| `Marshal.load(data)` | `JSON.parse(data)` + schema validation | CWE-502 |
| `JSON.load(s)` | `JSON.parse(s)` (no `create_additions`) | CWE-502 |
| `` `convert #{f} out.png` ``, `system("tar xf #{f}")` | `system("tar", "xf", f, exception: true)`; `Open3.capture2e("convert", "--", f, "out.png")` | CWE-78 |
| `open(params[:file])`, `URI.open(params[:url])` | `File.open(safe_path)`; for HTTP, `Net::HTTP` with a host allow-list | Pipe-command exec (removed in Ruby 4.0, still present in 3.x), SSRF · CWE-78, CWE-918 |
| `send_file params[:path]` | `send_file Rails.root.join("files", File.basename(name))` after a prefix check, or ActiveStorage | CWE-22 |
| `redirect_to params[:return_to]` | `redirect_to safe_internal_path(params[:return_to]) || root_path` | CWE-601 |
| `render params[:page]`, `render inline: str` | `render ALLOWED_PAGES.fetch(params[:page])` | CWE-22 / CWE-1336 |
| `eval`, `instance_eval(str)`, `class_eval(str)` | Plain method dispatch via allow-list | CWE-95 |
| `Digest::MD5.hexdigest(pw)` | `has_secure_password` / `BCrypt::Password.create(pw)` | CWE-916 |
| `rand`, `Random.new` for tokens | `SecureRandom.hex(32)` | CWE-338 |
| `validates :slug, format: /^[a-z]+$/` | `format: /\A[a-z]+\z/` | Multiline bypass · CWE-625 |
| `OpenSSL::SSL::VERIFY_NONE` | `VERIFY_PEER` (default) | CWE-295 |

## Framework specifics

- **Strong parameters:** `params.expect` (Rails 8) also rejects malformed nesting with a 400. Nested: `params.expect(post: [:title, tags: []])`. Set `config.action_controller.action_on_unpermitted_parameters = :raise` in dev/test.
- **ActiveRecord raw SQL:** Rails rejects non-attribute raw SQL in `order`/`pluck` unless it is wrapped in `Arel.sql`. Treat any `Arel.sql(...)` as a review point. Use `sanitize_sql_array(["... ?", v])` for hand-built fragments.
- **XSS:** `content_tag`, `tag.*` and `link_to` escape their content; `html_safe` marks a string trusted and skips escaping. For JSON in a `<script>` tag, use `json_escape`/`to_json` (Rails escapes `<>&` in `to_json` by default). Set a CSP via `config/initializers/content_security_policy.rb`, with a nonce generator.
- **CSRF:** `ActionController::Base` enables `protect_from_forgery`. API controllers (`ActionController::API`) skip CSRF and must use non-cookie auth (bearer tokens). Never call `skip_forgery_protection` on cookie-auth actions.
- **Sessions/cookies:** use `cookies.encrypted`/`signed`. Keep `cookies_serializer = :json`; `:marshal` turns a leaked `secret_key_base` into RCE. Rotate `secret_key_base` if it leaks. Call `reset_session` on login.
- **Secrets:** `bin/rails credentials:edit`, `config.require_master_key = true`. Never commit `master.key`. Add parameters to `config.filter_parameters` (`:passw, :token, :secret, :otp, :ssn` by default in new apps).
- **Authorization:** use Pundit (`authorize @record`, `policy_scope(Model)`) or Action Policy. Add `after_action :verify_authorized` to catch missed checks.
- **Uploads:** ActiveStorage with content-type and size validation (`content_type: %w[image/png image/jpeg]`, `size: { less_than: 5.megabytes }`). Serve via `rails_blob_path` with `disposition: :attachment` for non-images.
- **Encryption at rest:** `encrypts :ssn, deterministic: false` (ActiveRecord encryption).
- **Prod config:** `config.consider_all_requests_local = false`, `config.force_ssl = true`, `config.hosts` set (DNS rebinding / Host header), `config.log_level = :info`.

## What scanners flag (write code that passes)

Brakeman warning types (exact names) and what not to write:

| Brakeman warning | Don't write |
|---|---|
| SQL Injection | `#{}` inside any AR query string, `order`/`pluck`/`group` with params |
| Cross Site Scripting / (Content Tag) / (JSON) | `raw`, `html_safe`, `<%==`, `content_tag` with unescaped user attrs, `render json:` in HTML |
| Mass Assignment / Attribute Restriction | `permit!`, `new(params[:x])`, permitting `:admin`/`:role`/`*_id` |
| Command Injection | backticks, `%x`, `system`/`exec`/`spawn`/`popen` with interpolated strings |
| Dangerous Send | `send`/`try`/`public_send` with a user-controlled method name |
| Remote Code Execution | `constantize`/`safe_constantize`/`const_get` on params |
| Unsafe Deserialization / Remote Execution in YAML.load | `Marshal.load`, `YAML.load` (old Psych), `Oj.load`, `JSON.load` on input |
| Dangerous Evaluation | `eval`, `instance_eval`, `class_eval` with strings |
| File Access / Path Traversal | `File.*`, `send_file`, `IO.read`, `Kernel#open` with params |
| Dynamic Render Paths | `render params[:x]`, `render partial: params[:x]` |
| Unsafe Redirects | `redirect_to params[...]`, `redirect_to request.referer` |
| Unscoped Find | `Model.find(params[:id])` on tenant-owned models |
| Format Validation | `^...$` regex in `validates format:` |
| Cross-Site Request Forgery | missing `protect_from_forgery`, `skip_forgery_protection` |
| Session Settings / Session Manipulation | `secure: false`/`httponly: false` cookies, `session[params[:k]]` |
| Weak Hash | `Digest::MD5`/`SHA1` for passwords or integrity |
| SSL Verification Bypass | `verify_mode = OpenSSL::SSL::VERIFY_NONE` |
| Denial of Service | `Regexp.new(params[:q])`, `to_sym` on user input |
| Information Disclosure | `consider_all_requests_local = true` in prod |
| Unmaintained Dependencies | EOL Rails/Ruby versions |

CodeQL (`rb/sql-injection`, `rb/command-line-injection`, `rb/unsafe-deserialization`, `rb/code-injection`, `rb/reflected-xss`, `rb/kernel-open`) and Semgrep `p/ruby` / `p/rails` cover the same sinks. If you silence a Brakeman warning, record a reason in `config/brakeman.ignore` (`note` field).

## Dependency & config hygiene

- Commit `Gemfile.lock`. Use only `source "https://rubygems.org"`; pin private gems with a `source "..." do` block to prevent dependency confusion. `ASVS 5.0 V15.2.4`
- CI: `bundle audit check --update`, `brakeman -q --exit-on-warn --no-pager`, `ruby-audit` (Ruby/RubyGems CVEs). Also `bundle exec rubocop` with `rubocop-rails`.
- Install with `bundle config set --local deployment true` and `bundle config set --local without 'development test'` in prod images.
- Stay on a supported Rails release series (security fixes go only to the latest minors). Use a supported Ruby.
- Rack::Attack (or a gateway) for rate-limiting login, password reset and OTP endpoints. Rails 8 adds `rate_limit to:, within:` in controllers.

## Secure snippets

Controller with strong params + scoped lookup + allow-listed sort:
```ruby
class ProjectsController < ApplicationController
  SORTS = { "name" => :name, "created" => :created_at }.freeze
  DIRS  = { "asc" => :asc, "desc" => :desc }.freeze

  def index
    @projects = current_user.projects
      .where("name ILIKE ?", "%#{Project.sanitize_sql_like(params[:q].to_s)}%")
      .order(SORTS.fetch(params[:sort], :created_at) => DIRS.fetch(params[:dir], :desc))
      .limit(50)
  end

  def update
    project = current_user.projects.find(params[:id])
    project.update!(params.expect(project: [:name, :description]))
    redirect_to project
  end
end
```

Safe dispatch, YAML and command execution:
```ruby
EXPORTERS = { "csv" => CsvExporter, "pdf" => PdfExporter }.freeze
exporter = EXPORTERS.fetch(params[:format]) { raise ActionController::BadRequest }

config = YAML.safe_load(File.read(path), permitted_classes: [Date, Symbol], aliases: false)

out, status = Open3.capture2e("pdftotext", "--", upload_path, "-")
raise "pdftotext failed" unless status.success?
```

Safe internal redirect:
```ruby
def safe_internal_path(target)
  uri = URI.parse(target.to_s)
  uri.host.nil? && uri.scheme.nil? && target.start_with?("/") && !target.start_with?("//") ? target : nil
rescue URI::InvalidURIError
  nil
end
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/Ruby_on_Rails_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Ruby_on_Rails_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Mass_Assignment_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Mass_Assignment_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.md)
- https://guides.rubyonrails.org/security.html · https://brakemanscanner.org/docs/warning_types/ · https://rails-sqli.org/ · https://docs.ruby-lang.org/en/4.0/NEWS_md.html
