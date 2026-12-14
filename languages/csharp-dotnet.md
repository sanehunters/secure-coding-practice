# C# / .NET (ASP.NET Core, EF Core)

Scope: .NET 8+ server code (ASP.NET Core MVC, Razor Pages, Minimal APIs, Blazor Server) and EF Core 8+. Read TL;DR first.

## TL;DR rules

- **NET-01** In EF Core, use LINQ, or `FromSql($"... {x}")` / `FromSqlInterpolated` / `ExecuteSql($"...")`, which turn interpolation holes into parameters. Never pass an interpolated or concatenated string to `FromSqlRaw` / `ExecuteSqlRaw` / `SqlQueryRaw`. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **NET-02** With ADO.NET/Dapper, always bind: `cmd.Parameters.Add("@id", SqlDbType.Int).Value = id;` / `conn.QueryAsync<T>(sql, new { id })`. `CWE-89`
- **NET-03** Never use `BinaryFormatter`, `SoapFormatter`, `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, or Json.NET with `TypeNameHandling` other than `None`. Use `System.Text.Json` with concrete DTO types. `CWE-502 · ASVS 5.0 V1.5.2 · OWASP A08:2025`
- **NET-04** Create XML readers with `XmlReader.Create(s, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null })`. Never set `DtdProcessing.Parse` with a resolver. `CWE-611 · ASVS 5.0 V1.5.1`
- **NET-05** Add `AutoValidateAntiforgeryTokenAttribute` as a global MVC filter. For Minimal API form endpoints, call `app.UseAntiforgery()`. Never put `[IgnoreAntiforgeryToken]` on cookie-auth state-changing actions. `CWE-352 · ASVS 5.0 V3.5.1`
- **NET-06** Let Razor `@expr` encode output. Never pass user data to `@Html.Raw`, `HtmlString` or `MarkupString` (Blazor). For JS contexts, use `JavaScriptEncoder.Default` or `JsonSerializer`. `CWE-79 · ASVS 5.0 V1.2.1, V3.2.2`
- **NET-07** Start processes with `UseShellExecute = false` and `ArgumentList.Add(arg)`. Never use `cmd.exe /c` or `/bin/sh -c` with user data, and never build `Arguments` strings from input. `CWE-78 · CWE-88 · ASVS 5.0 V1.2.5`
- **NET-08** Require authentication by default: set `FallbackPolicy = RequireAuthenticatedUser()`, use `[AllowAnonymous]` only where intended, and do object-level checks with `IAuthorizationService.AuthorizeAsync(User, resource, policy)`. `CWE-862 · CWE-639 · ASVS 5.0 V8.2.1, V8.2.2 · OWASP A01:2025`
- **NET-09** Bind requests to DTOs/records that contain only the editable fields. Never bind EF entities directly (overposting). `CWE-915 · ASVS 5.0 V15.3.3`
- **NET-10** Protect app secrets and tokens with the Data Protection API (`IDataProtectionProvider.CreateProtector("Purpose.v1")`). Persist keys to shared storage and encrypt them at rest (`PersistKeysTo*` + `ProtectKeysWith*`). `CWE-311 · ASVS 5.0 V11.1.1, V13.3.1`
- **NET-11** Crypto: `RandomNumberGenerator.GetBytes/GetInt32`, `AesGcm`, `CryptographicOperations.FixedTimeEquals`, Identity `PasswordHasher<T>` or `Rfc2898DeriveBytes.Pbkdf2(..., 600_000, HashAlgorithmName.SHA256, 32)`. Never use `System.Random`, MD5/SHA1, DES/3DES, or ECB. `CWE-338 · CWE-327 · CWE-916 · ASVS 5.0 V11.3.2, V11.4.2, V11.5.1`
- **NET-12** Never disable TLS validation (`ServerCertificateCustomValidationCallback = (_,_,_,_) => true`, `DangerousAcceptAnyServerCertificateValidator`). `CWE-295 · ASVS 5.0 V12.3.2`
- **NET-13** Normalise paths with `Path.GetFullPath(Path.Combine(root, name))` and check `StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)`. `Path.Combine` drops `root` when `name` is absolute. `CWE-22 · ASVS 5.0 V5.3.2`
- **NET-14** Only use `UseDeveloperExceptionPage` / detailed errors when `env.IsDevelopment()`. In prod, use `UseExceptionHandler` + `UseHsts` + `UseHttpsRedirection`, and return ProblemDetails without stack traces. `CWE-209 · ASVS 5.0 V13.4.2, V16.5.1`
- **NET-15** Enable NuGet audit (`<NuGetAuditMode>all</NuGetAuditMode>`) and the .NET security analyzers (`<AnalysisModeSecurity>All</AnalysisModeSecurity>`), and treat security CA warnings as errors. `CWE-1395 · ASVS 5.0 V15.2.1 · OWASP A03:2025`

## Dangerous APIs → safe alternatives

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = '{n}'")` | `db.Users.FromSql($"SELECT * FROM Users WHERE Name = {n}")` or `.Where(u => u.Name == n)` | SQLi · CWE-89 |
| `FromSqlRaw("... " + n)` | `FromSqlRaw("... WHERE Name = {0}", n)` or `new SqlParameter("@n", n)` | CWE-89 |
| `ExecuteSqlRaw($"DELETE ... {id}")` | `ExecuteSql($"DELETE FROM T WHERE Id = {id}")` / `ExecuteDelete()` | CWE-89 |
| `new SqlCommand("... '" + x + "'")` | `cmd.Parameters.Add("@x", SqlDbType.NVarChar, 100).Value = x;` | CWE-89 |
| `.OrderBy(userColumn)` via Dynamic LINQ strings | `switch` / dictionary of `Expression<Func<T, object>>` | Injection · CWE-89/CWE-94 |
| `new BinaryFormatter().Deserialize(s)` | `JsonSerializer.Deserialize<OrderDto>(s, opts)` | CWE-502 (removed in .NET 9) |
| `JsonConvert.DeserializeObject(s, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All })` | `TypeNameHandling.None` (default), or `System.Text.Json` with `[JsonDerivedType]` allow-list | CWE-502 |
| `new XmlDocument { XmlResolver = new XmlUrlResolver() }`, `DtdProcessing.Parse` | `XmlReaderSettings { DtdProcessing = Prohibit, XmlResolver = null }` | XXE · CWE-611 |
| `XmlSerializer.Deserialize(stream)` on untrusted input | `Deserialize(XmlReader.Create(stream, safeSettings))` with a fixed `typeof(T)` | CWE-611 / CWE-502 |
| `@Html.Raw(Model.Comment)` | `@Model.Comment`; sanitize with `HtmlSanitizer` (Ganss.Xss) if HTML is required | XSS · CWE-79 |
| `<script>var x = '@Model.Name';</script>` | `<script>var x = @Json.Serialize(Model.Name);</script>` or a `data-` attribute | CWE-79 |
| `Process.Start("cmd.exe", "/c convert " + f)` | `new ProcessStartInfo("convert") { UseShellExecute = false, ArgumentList = { "--", f } }` | CWE-78 |
| `File.ReadAllText(Path.Combine(root, name))` | Full-path + prefix check (see snippet) | CWE-22 |
| `return Redirect(returnUrl)` | `if (Url.IsLocalUrl(returnUrl)) return LocalRedirect(returnUrl);` | CWE-601 |
| `new Random().Next()` for tokens | `RandomNumberGenerator.GetInt32(...)`, `RandomNumberGenerator.GetHexString(64)` (.NET 8) | CWE-338 |
| `MD5.Create()`, `SHA1.Create()` for passwords/integrity | `PasswordHasher<T>` / `SHA256.HashData` (integrity only) | CWE-327/CWE-916 |
| `Aes` with `CipherMode.ECB`/CBC without MAC | `new AesGcm(key, tagSizeInBytes: 16)` with a unique 12-byte nonce | CWE-327 · ASVS V11.3.3 |
| `a == b` on HMACs/tokens | `CryptographicOperations.FixedTimeEquals(a, b)` | Timing · CWE-208 |
| `new Regex(userPattern)` / no timeout | `Regex.Escape(input)`, `RegexOptions.NonBacktracking` or `matchTimeout: TimeSpan.FromMilliseconds(200)` | ReDoS · CWE-1333 |
| `TokenValidationParameters { ValidateIssuer = false, ValidateAudience = false }` | Validate issuer, audience, lifetime and signing key; pin `ValidAlgorithms` | CWE-347 |
| `catch (Exception ex) { return Ok(ex.ToString()); }` | Log `ex`; return `Problem()` with a generic message | CWE-209 |

## Framework specifics

- **Pipeline order:** `UseExceptionHandler` → `UseHsts` → `UseHttpsRedirection` → `UseRouting` → `UseCors` → `UseAuthentication` → `UseAuthorization` → `UseAntiforgery` → endpoints.
- **Authorization:** `builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());`. Use resource-based handlers (`AuthorizationHandler<TRequirement, TResource>`) for ownership checks. Add EF Core global query filters (`HasQueryFilter(e => e.TenantId == _tenant.Id)`) for multi-tenant isolation (ASVS V8.4.1).
- **Antiforgery:** Razor Pages and `<form>` tag helpers emit tokens automatically. MVC: `services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()))`. Pure bearer-token APIs don't need CSRF tokens, but must not also accept cookie auth.
- **Cookies:** `options.Cookie.SecurePolicy = CookieSecurePolicy.Always; HttpOnly = true; SameSite = SameSiteMode.Lax`. Prefix the name with `__Host-`.
- **Data Protection:** `services.AddDataProtection().SetApplicationName("app").PersistKeysToAzureBlobStorage(...).ProtectKeysWithAzureKeyVault(...)` (or `PersistKeysToFileSystem` + `ProtectKeysWithCertificate`). For short-lived tokens, use a purpose string per use and `ToTimeLimitedDataProtector()`.
- **Identity:** set `PasswordOptions.RequiredLength >= 8` (ASVS recommends 15). Enable lockout (`Lockout.MaxFailedAccessAttempts`) and `RequireConfirmedAccount`.
- **Request limits:** Kestrel `Limits.MaxRequestBodySize`, `[RequestSizeLimit]`, `FormOptions.MultipartBodyLengthLimit`. Rate limiting: `builder.Services.AddRateLimiter(...)` + `[EnableRateLimiting]`.
- **Uploads (`IFormFile`):** enforce length, allow-list extension + magic bytes, store with `Path.GetRandomFileName()` outside `wwwroot`, never trust `FileName`.
- **CORS:** list explicit origins. Never use `AllowAnyOrigin()` with `AllowCredentials()` (the framework throws), and never reflect the request `Origin`.
- **Blazor:** `MarkupString` is raw HTML. In JS interop, never pass user strings to `eval`.
- **Secrets:** User Secrets in dev, Key Vault / environment in prod. Never put connection strings with passwords in `appsettings.json` in the repo.

## What scanners flag (write code that passes)

Roslyn .NET analyzers (CAxxxx), Security Code Scan (SCSxxxx), CodeQL `csharp` and Semgrep `p/csharp` flag the following. Don't write:
- Tainted string to `SqlCommand`/`FromSqlRaw`/`ExecuteSqlRaw`: **CA2100**, **CA3001**, SCS0002, CodeQL `cs/sql-injection`.
- `BinaryFormatter`/`LosFormatter`/`NetDataContractSerializer` usage: **CA2300–CA2315**, **SYSLIB0011**. Json.NET `TypeNameHandling` ≠ `None`: **CA2326–CA2330**. CodeQL `cs/unsafe-deserialization-untrusted-input`.
- Insecure XML: **CA3075** (insecure DTD processing), **CA3077**, **CA5369–CA5372**.
- Tainted `Process.Start`: **CA3006**, SCS0001. Tainted file path: **CA3003**, SCS0018. Tainted redirect: **CA3007**. XSS: **CA3002**. Regex injection: **CA3012**.
- MVC POST actions without antiforgery: **CA3147** (MVC 5), **CA5391** (ASP.NET Core), SCS0016.
- Weak crypto: **CA5350** (TripleDES/SHA1), **CA5351** (DES/MD5/RC2), **CA5358** (review cipher modes), **CA5379** (weak KDF hash), **CA5385** (RSA < 2048), **CA5394** (`System.Random`).
- TLS: **CA5359** (cert validation disabled), **CA5364/CA5386/CA5397/CA5398** (hardcoded or deprecated `SslProtocols`).
- Hardcoded secrets in source or `appsettings*.json` (secret scanning, SCS0015).

Fix the code rather than adding `#pragma warning disable`. If you must suppress, use `[SuppressMessage(..., Justification = "...")]` on the narrowest scope.

## Dependency & config hygiene

- `Directory.Build.props`: `<NuGetAudit>true</NuGetAudit>`, `<NuGetAuditMode>all</NuGetAuditMode>`, `<NuGetAuditLevel>low</NuGetAuditLevel>`, `<AnalysisModeSecurity>All</AnalysisModeSecurity>`, `<WarningsAsErrors>NU1901;NU1902;NU1903;NU1904</WarningsAsErrors>`, `<Nullable>enable</Nullable>`.
- Lock dependencies: `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>` + `dotnet restore --locked-mode` in CI. Configure **Package Source Mapping** in `nuget.config` to prevent dependency confusion. `ASVS 5.0 V15.2.4`
- CI: `dotnet list package --vulnerable --include-transitive`. Produce an SBOM (`CycloneDX` dotnet tool or `Microsoft.Sbom.Tool`). `ASVS 5.0 V15.1.2`
- Run on a supported .NET (LTS/STS in support). `ASPNETCORE_ENVIRONMENT=Production` in prod images; containers run as non-root (`USER app` in the official images).

## Secure snippets

EF Core + ownership check:
```csharp
app.MapGet("/orders/{id:int}", async (int id, AppDb db, ClaimsPrincipal user) =>
{
    var uid = user.FindFirstValue(ClaimTypes.NameIdentifier);
    var order = await db.Orders.AsNoTracking()
        .Where(o => o.Id == id && o.OwnerId == uid)
        .Select(o => new OrderDto(o.Id, o.Total, o.Status))
        .SingleOrDefaultAsync();
    return order is null ? Results.NotFound() : Results.Ok(order);
}).RequireAuthorization();

var rows = await db.Users.FromSql($"SELECT * FROM dbo.Users WHERE Email = {email}").ToListAsync();
```

Process + path:
```csharp
static string SafePath(string root, string name)
{
    var rootFull = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
    var full = Path.GetFullPath(Path.Combine(rootFull, name));
    if (!full.StartsWith(rootFull, StringComparison.Ordinal)) throw new UnauthorizedAccessException();
    return full;
}
var psi = new ProcessStartInfo("/usr/bin/pdftotext") { UseShellExecute = false, RedirectStandardOutput = true };
psi.ArgumentList.Add("--"); psi.ArgumentList.Add(SafePath(uploadRoot, fileName)); psi.ArgumentList.Add("-");
using var p = Process.Start(psi)!;
```

Safe XML + Data Protection:
```csharp
var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, MaxCharactersInDocument = 10_000_000 };
using var reader = XmlReader.Create(stream, settings);

var protector = dpProvider.CreateProtector("Invites.v1").ToTimeLimitedDataProtector();
string token = protector.Protect(inviteId.ToString(), lifetime: TimeSpan.FromHours(24));
string id = protector.Unprotect(token); // throws CryptographicException if tampered/expired
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/DotNet_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/DotNet_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Password_Storage_Cheat_Sheet.md)
- https://learn.microsoft.com/aspnet/core/security/ · https://learn.microsoft.com/ef/core/querying/sql-queries · https://learn.microsoft.com/dotnet/fundamentals/code-analysis/quality-rules/security-warnings · https://learn.microsoft.com/dotnet/standard/serialization/binaryformatter-security-guide
