# Java / Kotlin (server) secure coding

Scope: JVM server code on Java 17+ and Kotlin, covering Spring Boot 3/4, Spring Security 6/7, JPA/Hibernate, JDBC, JAXP XML, serialization, expression languages, logging and Ktor. Android is out of scope (see `AND-*`).
Mappings use `CWE · ASVS 5.0 requirement · OWASP Top 10:2025`.

## TL;DR rules

- **JAVA-01** Bind requests to DTOs/records annotated with Bean Validation (`@Valid`, `@NotBlank`, `@Size`, `@Pattern`), never to JPA entities. Copy allowed fields into the entity yourself.
- **JAVA-02** SQL/JPQL: use `PreparedStatement` `?`, JPA `:named` parameters, Spring Data derived queries or jOOQ binds. Never concatenate into `createQuery`, `createNativeQuery`, `JdbcTemplate` or `@Query`, and remember that Kotlin `"$x"` templates are concatenation too.
- **JAVA-03** Every JAXP factory (`DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory`, `SchemaFactory`, `Validator`) must disable DOCTYPE or external entities before parsing untrusted XML.
- **JAVA-04** Never call `ObjectInputStream.readObject`, `XMLDecoder`, XStream without an allowlist, Jackson default typing (`activateDefaultTyping`, `@JsonTypeInfo(use = Id.CLASS)`) or SnakeYAML `new Yaml()` (pre-2.0) on untrusted input. If Java serialization is unavoidable, use an `ObjectInputFilter` allowlist.
- **JAVA-05** Never evaluate user input as SpEL, OGNL, MVEL, JEXL, EL, Groovy, `ScriptEngine` or template source. If an expression is required, use `SimpleEvaluationContext.forReadOnlyDataBinding()`.
- **JAVA-06** Use Log4j 2 ≥ 2.17.1 (prefer the latest 2.x) and never Log4j 1.x. Log with placeholders (`log.info("user={}", id)`), and never pass user data to `InitialContext.lookup`.
- **JAVA-07** Run processes with `new ProcessBuilder(List.of("/usr/bin/tool", "--", arg))`. Never use `Runtime.exec(String)` built from input, or `sh -c` / `cmd /c`.
- **JAVA-08** Use `SecureRandom` (or `UUID.randomUUID()`) for tokens, IDs and nonces, never `java.util.Random`, `Math.random` or `ThreadLocalRandom`.
- **JAVA-09** Crypto: `Cipher.getInstance("AES/GCM/NoPadding")` with a 12-byte random IV, never `"AES"`, which defaults to ECB. Use RSA-OAEP, SHA-256+, and `DelegatingPasswordEncoder`/Argon2/BCrypt for passwords.
- **JAVA-10** TLS: never install a trust-all `X509TrustManager` or a `HostnameVerifier` that returns `true`. Use the platform defaults plus a custom truststore for private CAs.
- **JAVA-11** Spring Security: deny by default with `anyRequest().authenticated()`, keep CSRF on for cookie sessions, use `@EnableMethodSecurity` + `@PreAuthorize`, and check object ownership in services.
- **JAVA-12** Paths: `base.resolve(name).normalize()` must `startsWith(base)`, comparing real paths. Prefer generated IDs to filenames. Never return a user-controlled Spring view name.
- **JAVA-13** Templates escape by default: use Thymeleaf `th:text` (not `th:utext`) and JSP `<c:out>`. Never construct FreeMarker/Velocity/Thymeleaf templates or fragment expressions from input.
- **JAVA-14** Production config: actuator exposes `health` only (or runs on a separate management port with authentication), `server.error.include-stacktrace=never`, no default credentials, and secrets come from the environment or a vault.
- **JAVA-15** Supply chain: use the Maven/Gradle lockfile or dependency verification, run OWASP Dependency-Check or another SCA tool, and run SpotBugs+FindSecBugs, Semgrep and CodeQL in CI.

## Dangerous APIs → safe alternatives

| ID | Don't (insecure) | Do (secure) | Why / mapping |
|---|---|---|---|
| JAVA-02 | `stmt.executeQuery("... WHERE n='" + n + "'")` | `ps = conn.prepareStatement("... WHERE n = ?"); ps.setString(1, n)` | CWE-89 · V1.2.4 · A05:2025 |
| JAVA-02 | `em.createQuery("from User where name='" + n + "'")` | `em.createQuery("from User u where u.name = :n", User.class).setParameter("n", n)` | CWE-89 · V1.2.4 · A05:2025 |
| JAVA-02 | `jdbcTemplate.query("..." + x, ...)`; `@Query(nativeQuery=true)` with SpEL concatenation | `jdbcTemplate.query("... = ?", mapper, x)`; `NamedParameterJdbcTemplate` | CWE-89 · V1.2.4 |
| JAVA-02 | `Sort.by(userField)`, `JpaSort.unsafe(user)`, `"ORDER BY " + col` | Map the user key to an allowlisted property: `Sort.by(ALLOWED.get(key))` | CWE-89 · V1.2.4 |
| JAVA-03 | `DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(in)` | Set `disallow-doctype-decl`=true, `FEATURE_SECURE_PROCESSING`, `setXIncludeAware(false)`, `setExpandEntityReferences(false)` | CWE-611/776 · V1.5.1 · A02:2025 |
| JAVA-03 | `XMLInputFactory.newInstance()` defaults | `setProperty(XMLInputFactory.SUPPORT_DTD, false)`; `IS_SUPPORTING_EXTERNAL_ENTITIES=false` | CWE-611 · V1.5.1 |
| JAVA-03 | `TransformerFactory.newInstance()` for untrusted XML/XSLT | `setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "")` and `ACCESS_EXTERNAL_STYLESHEET, ""`; never untrusted XSLT | CWE-611 · V1.5.1 · V1.3.5 |
| JAVA-04 | `new ObjectInputStream(in).readObject()` | JSON into concrete DTOs; if unavoidable, `ois.setObjectInputFilter(allowlist)` | CWE-502 · V1.5.2 · A08:2025 |
| JAVA-04 | `mapper.activateDefaultTyping(...)`, `@JsonTypeInfo(use = Id.CLASS)` | Concrete types; `Id.NAME` + `@JsonSubTypes`; a `PolymorphicTypeValidator` allowlist | CWE-502 · V1.5.2 · A08:2025 |
| JAVA-04 | `new Yaml().load(s)` (SnakeYAML < 2), `new XMLDecoder(in)`, XStream with default permissions | `new Yaml(new SafeConstructor(new LoaderOptions()))`; XStream `allowTypes(...)` | CWE-502 · V1.5.2 · A08:2025 |
| JAVA-05 | `new SpelExpressionParser().parseExpression(user).getValue()` | No user expressions; `SimpleEvaluationContext.forReadOnlyDataBinding().build()` for a fixed expression | CWE-917 · V1.3.2 · A05:2025 |
| JAVA-05 | OGNL `Ognl.getValue(user, ...)`, `ScriptEngine.eval(user)`, `GroovyShell.evaluate(user)`, JEXL/MVEL | A fixed dispatch map, or a sandboxed DSL with an allowlisted grammar | CWE-917/95 · V1.3.2 · A05:2025 |
| JAVA-06 | `new InitialContext().lookup(userString)`; Log4j < 2.17.1 | No dynamic JNDI; keep `com.sun.jndi.*.object.trustURLCodebase=false` (the default) | CWE-917/502 · V1.3.8 · A03:2025 |
| JAVA-06 | `log.info("login " + user)` with raw CR/LF; logging passwords or tokens | `log.info("login user={}", user)` with a JSON encoder or `%enc{}`; mask secrets | CWE-117/532 · V16.4.1 · V16.2.5 · A09:2025 |
| JAVA-07 | `Runtime.getRuntime().exec("convert " + f)`, `exec(new String[]{"sh","-c",cmd})` | `new ProcessBuilder("/usr/bin/convert", "--", f, out).start()` | CWE-78/88 · V1.2.5 · A05:2025 |
| JAVA-08 | `new Random()`, `Math.random()`, `RandomStringUtils.random()` for tokens | `SecureRandom` → 32 bytes → `Base64.getUrlEncoder().withoutPadding()` | CWE-338 · V11.5.1 · A04:2025 |
| JAVA-09 | `Cipher.getInstance("AES")`, `"AES/ECB/..."`, `"DES"`, `"RC4"`, a static IV | `"AES/GCM/NoPadding"` + `GCMParameterSpec(128, randomIv12)` | CWE-327/329 · V11.3.1 · V11.3.2 · V11.3.4 · A04:2025 |
| JAVA-09 | `MessageDigest.getInstance("MD5"/"SHA-1")` for security; `"RSA/ECB/PKCS1Padding"` | `SHA-256`; `RSA/ECB/OAEPWithSHA-256AndMGF1Padding` | CWE-327/328 · V11.4.1 · V11.3.1 |
| JAVA-09 | `sha256(password)`, `NoOpPasswordEncoder`, `StandardPasswordEncoder` | `PasswordEncoderFactories.createDelegatingPasswordEncoder()`, `Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()` | CWE-916 · V11.4.2 · A04:2025 |
| JAVA-09 | `token.equals(expected)` on MACs | `MessageDigest.isEqual(a, b)` | V11.2.4 |
| JAVA-10 | A `TrustManager` with empty `checkServerTrusted`; `(h, s) -> true`; `NoopHostnameVerifier` | Defaults; `TrustManagerFactory` with a custom `KeyStore` for private CAs | CWE-295 · V12.3.2 · A07:2025 |
| JAVA-11 | `http.csrf(c -> c.disable())` with cookie sessions; `permitAll()` as the default | CSRF on (`CookieCsrfTokenRepository` for SPAs); `anyRequest().authenticated()` | CWE-352/862 · V3.5.1 · V8.2.1 · A01:2025 |
| JAVA-11 | `repo.findById(id)` returned without an owner check | `repo.findByIdAndOwnerId(id, principal.id())` or `@PostAuthorize("returnObject.owner == authentication.name")` | CWE-639 · V8.2.2 · A01:2025 |
| JAVA-12 | `new File(base, request.getParameter("f"))`, `Paths.get(base + name)` | `Path p = base.resolve(name).normalize(); if (!p.startsWith(base)) reject` (base is `toRealPath()`) | CWE-22 · V5.3.2 · A01:2025 |
| JAVA-12 | `return userInput;` as a view name from a `@Controller` | Return fixed view names; `@RestController` / `@ResponseBody` for data | CWE-1336 · V1.3.7 |
| JAVA-13 | `th:utext="${x}"`, `<%= request.getParameter("x") %>`, `response.getWriter().write(userStr)` | `th:text`; `<c:out value="${x}"/>`; OWASP Java Encoder `Encode.forHtml(x)` | CWE-79 · V1.2.1 · A05:2025 |
| JAVA-13 | `new Template("t", new StringReader(userTpl), cfg)` (FreeMarker/Velocity) | Templates from the classpath only. For user-authored text, use a logic-less engine (Mustache) | CWE-1336 · V1.3.7 · A05:2025 |
| JAVA-16 | `restClient.get().uri(userUrl)`, `new URL(user).openConnection()` | An allowlisted host; resolve and reject non-public IPs; disable redirects; timeouts | CWE-918 · V1.3.6 · V15.3.2 · A01:2025 |
| JAVA-17 | `return "redirect:" + request.getParameter("next")` | Relative-path check or an allowlist of hosts | CWE-601 · V3.7.2 · A01:2025 |
| JAVA-18 | `ctx.search(base, "(uid=" + u + ")", ...)`; `xpath.evaluate("//u[@n='" + n + "']")` | `ctx.search(base, "(uid={0})", new Object[]{u}, sc)`; XPath variable resolver | CWE-90/643 · V1.2.6 · V1.2.7 · A05:2025 |
| JAVA-19 | `Pattern.compile(userRegex)`; `(a+)+` on unbounded input | `Pattern.quote(user)`; bound input length; RE2/J for untrusted patterns | CWE-1333 · V1.2.9 · V1.3.12 |
| JAVA-20 | `catch (Exception e) { return e.getMessage(); }`; `printStackTrace()` to the response | `@ControllerAdvice` returning `ProblemDetail` with a generic message; log server-side | CWE-209 · V16.5.1 · A10:2025 |

## Framework specifics

**Spring Boot / Spring Security**
- Define a `SecurityFilterChain` bean (WebSecurityConfigurerAdapter was removed in 6.x). Use `authorizeHttpRequests` with explicit `requestMatchers(...)` and end with `.anyRequest().authenticated()` or `.denyAll()`.
- Enable `@EnableMethodSecurity` and `@PreAuthorize("hasAuthority('SCOPE_orders:write')")` on service methods. Never rely on hiding UI elements (CWE-602 · V8.3.1).
- CSRF stays enabled for browser and cookie sessions. Disabling it is acceptable only for stateless bearer-token APIs (`SessionCreationPolicy.STATELESS`) that never read cookies.
- JWT resource server: `oauth2ResourceServer(o -> o.jwt(...))` with `issuer-uri`. Add an audience validator (`JwtValidators.createDefaultWithIssuer` + a `JwtClaimValidator` for `aud`) (V9.2.3).
- Sessions: rotate the session on login (`sessionFixation().changeSessionId()`, the default). Set `server.servlet.session.cookie.secure=true`, `http-only=true` and `same-site=lax` (V3.3.1 · V7.2.4).
- Headers: the Spring Security defaults (HSTS, nosniff, frame options) stay on. Add `headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives("default-src 'self'; frame-ancestors 'none'")))`.
- Mass assignment: use `@RequestBody` DTOs/records. For legacy `@ModelAttribute` binding, add `@InitBinder` → `binder.setAllowedFields(...)` (CWE-915 · V15.3.3 · A08:2025).
- CORS: `CorsConfiguration.setAllowedOrigins(List.of("https://app.example"))`. Never `addAllowedOriginPattern("*")` with `setAllowCredentials(true)` (CWE-942 · V3.4.2).
- Actuator: `management.endpoints.web.exposure.include=health,info`. Never expose `env`, `heapdump`, `jolokia`, `gateway` or `loggers` publicly (V13.4.5).
- Errors: `server.error.include-stacktrace=never`, `include-message=never`, `include-binding-errors=never` (V16.5.1).
- Uploads: set `spring.servlet.multipart.max-file-size` and `max-request-size`. Store files with generated names outside the web root, and check type by content (V5.2.1 · V5.2.2).
- Outbound calls: configure `RestClient`/`WebClient` with connect and read timeouts. Disable redirect following for user-influenced URLs.

**JPA / Hibernate / JDBC**
- Use Criteria API or QueryDSL with typed paths. `CriteriaBuilder.literal(userString)` in `ORDER BY` and string-built `@Query` are sinks.
- Native queries use positional or named binds only. Turn off `spring.jpa.show-sql` in production, because it logs PII.

**XML**
- Apply the hardened factory settings from the snippet below. Libraries that wrap JAXP (dom4j `SAXReader`, JDOM `SAXBuilder`, Jackson XML, JAXB `Unmarshaller` over a raw `Source`) need the same features.

**Serialization**
- Disable Java serialization endpoints such as RMI, JMX over the network, and remote Spring HTTP invokers.
- Set a JVM-wide `-Djdk.serialFilter=...;!*` as a backstop. On Java 17+, use `ObjectInputFilter.rejectUndecidedClass()`.

**Kotlin**
- String templates in SQL (`"... WHERE id = $id"`) are injection, exactly like `+`. Use Exposed DSL (`Users.select { Users.id eq id }`), `exec(stmt, args)` with binds, or jOOQ.
- Prefer `kotlinx.serialization` with sealed classes for polymorphism, which avoids class-name type ids. `!!` on untrusted data causes 500s; validate first.

**Ktor**
- `install(Authentication) { jwt { verifier(JWT.require(Algorithm.RSA256(pub, null)).withIssuer(iss).withAudience(aud).build()) } }`, then wrap routes in `authenticate { }`.
- `install(Sessions)` with `cookie.secure = true`, `cookie.httpOnly = true`, `cookie.extensions["SameSite"] = "lax"`, and `SessionTransportTransformerEncrypt` (or a signing transformer) with keys from config. Never inline the keys.
- `install(CSRF)` for cookie sessions, and `install(CORS) { allowHost("app.example", schemes = listOf("https")) }`. Never call `anyHost()` with credentials.
- Set request size limits at the engine/reverse proxy, and use `call.receive<Dto>()` with validation (the `RequestValidation` plugin).
- `install(StatusPages)` returns generic errors. `staticFiles`/`staticResources` take a fixed base dir, and `call.respondFile(File(base, userName))` is a traversal sink.

## What scanners flag (write code that passes)

- **SpotBugs + FindSecBugs.** Don't write code that triggers these bug patterns:
  - SQL: `SQL_INJECTION_JDBC`, `SQL_INJECTION_JPA`, `SQL_INJECTION_SPRING_JDBC`, `SQL_INJECTION_HIBERNATE`.
  - Commands and expressions: `COMMAND_INJECTION`, `SPEL_INJECTION`, `EL_INJECTION`, `OGNL_INJECTION`, `SCRIPT_ENGINE_INJECTION`, `GROOVY_SHELL`.
  - XXE: `XXE_DOCUMENT`, `XXE_SAXPARSER`, `XXE_XMLREADER`, `XXE_XMLSTREAMREADER`, `XXE_DTD_TRANSFORM_FACTORY`, `XXE_XSLT_TRANSFORM_FACTORY`, `XXE_SCHEMA_FACTORY`.
  - Deserialization: `OBJECT_DESERIALIZATION`, `JACKSON_UNSAFE_DESERIALIZATION`, `XML_DECODER`.
  - Paths and redirects: `PATH_TRAVERSAL_IN`, `PATH_TRAVERSAL_OUT`, `URLCONNECTION_SSRF_FD`, `UNVALIDATED_REDIRECT`, `SPRING_UNVALIDATED_REDIRECT`.
  - Randomness and hashing: `PREDICTABLE_RANDOM`, `WEAK_MESSAGE_DIGEST_MD5`, `WEAK_MESSAGE_DIGEST_SHA1`.
  - Ciphers: `ECB_MODE`, `CIPHER_INTEGRITY`, `STATIC_IV`, `DES_USAGE`, `RSA_NO_PADDING`.
  - TLS and keys: `WEAK_TRUST_MANAGER`, `WEAK_HOSTNAME_VERIFIER`, `HARD_CODE_PASSWORD`, `HARD_CODE_KEY`.
  - CSRF and cookies: `SPRING_CSRF_PROTECTION_DISABLED`, `SPRING_CSRF_UNRESTRICTED_REQUEST_MAPPING`, `INSECURE_COOKIE`, `HTTPONLY_COOKIE`.
  - Logging and XSS: `CRLF_INJECTION_LOGS`, `XSS_SERVLET`.
  - Templates: `TEMPLATE_INJECTION_FREEMARKER`, `TEMPLATE_INJECTION_VELOCITY`, `TEMPLATE_INJECTION_PEBBLE`.
  - Other injection and binding: `LDAP_INJECTION`, `XPATH_INJECTION`, `PERMISSIVE_CORS`, `ENTITY_MASS_ASSIGNMENT`, `INFORMATION_EXPOSURE_THROUGH_AN_ERROR_MESSAGE`.
- **Semgrep `p/java`, `p/kotlin`, `p/findsecbugs`:**
  - SQL: `java.lang.security.audit.formatted-sql-string`, `java.lang.security.audit.sqli.{jdbc,jpa,hibernate}-sqli`, `java.spring.security.injection.tainted-sql-string`.
  - Commands: `java.lang.security.audit.command-injection-formatted-runtime-call`, `command-injection-process-builder`.
  - XXE: `java.lang.security.audit.xxe.documentbuilderfactory-disallow-doctype-decl-missing`, `saxparserfactory-disallow-doctype-decl-missing`, `transformerfactory-dtds-not-disabled`, `java.lang.security.xmlinputfactory-possible-xxe`.
  - Deserialization: `java.lang.security.audit.object-deserialization`, `java.lang.security.jackson-unsafe-deserialization`, `java.lang.security.use-snakeyaml-constructor`, `java.lang.security.audit.xml-decoder`.
  - Expression languages: `java.spring.security.audit.spel-injection`, `java.lang.security.audit.ognl-injection`, `el-injection`, `script-engine-injection`, `dangerous-groovy-shell`.
  - Ciphers and randomness: `java.lang.security.audit.crypto.{ecb-cipher,use-of-aes-ecb,no-static-initialization-vector,weak-random,use-of-md5,use-of-sha1,des-is-deprecated,rsa-no-padding}`.
  - TLS: `crypto.ssl.insecure-trust-manager`, `crypto.ssl.insecure-hostname-verifier`.
  - Spring config: `java.spring.security.audit.spring-csrf-disabled`, `spring-actuator-fully-enabled`, `spring-unvalidated-redirect`, `java.spring.security.unrestricted-request-mapping`.
  - Logging and cookies: `java.lang.security.audit.crlf-injection-logs`, `cookie-missing-httponly`, `cookie-missing-secure-flag`, `permissive-cors`.
  - Kotlin: `kotlin.lang.security.{command-injection-formatted-runtime-call,ecb-cipher,use-of-md5,weak-rsa,cookie-missing-secure-flag}`.
- **CodeQL (`java-kotlin`):**
  - Injection: `java/sql-injection`, `java/concatenated-sql-query`, `java/command-line-injection`, `java/concatenated-command-line`.
  - Parsers and deserialization: `java/xxe`, `java/unsafe-deserialization`.
  - Expression and template injection: `java/spel-expression-injection`, `java/ognl-injection`, `java/mvel-expression-injection`, `java/jexl-expression-injection`, `java/groovy-injection`, `java/jndi-injection`, `java/server-side-template-injection`.
  - Paths and requests: `java/path-injection`, `java/partial-path-traversal`, `java/zipslip`, `java/ssrf`, `java/unvalidated-url-redirection`.
  - XSS and other injection: `java/xss`, `java/ldap-injection`, `java/xml-xpath-injection`, `java/xslt-injection`, `java/log-injection`.
  - Crypto and randomness: `java/insecure-randomness`, `java/weak-cryptographic-algorithm`, `java/potentially-weak-cryptographic-algorithm`, `java/static-initialization-vector`, `java/rsa-without-oaep`, `java/insufficient-key-size`.
  - TLS: `java/insecure-trustmanager`, `java/unsafe-hostname-verification`.
  - Spring config and cookies: `java/spring-disabled-csrf-protection`, `java/spring-boot-exposed-actuators`, `java/insecure-cookie`, `java/sensitive-cookie-not-httponly`.
  - Tokens and leaks: `java/missing-jwt-signature-check`, `java/sensitive-log`, `java/stack-trace-exposure`, `java/error-message-exposure`.
  - Regex and temp files: `java/polynomial-redos`, `java/regex-injection`, `java/local-temp-file-or-directory-information-disclosure`.
- Suppress a verified false positive narrowly, with `@SuppressFBWarnings(value = "PATH_TRAVERSAL_IN", justification = "...")` or `// nosemgrep: <id>` plus the reason.

## Dependency & config hygiene

- Maven: enforce versions with the Maven Enforcer (`dependencyConvergence`, `banDuplicatePomDependencyVersions`), and use only `https` repositories (CodeQL `java/maven-non-https-url`).
- Gradle: enable dependency locking (`dependencyLocking { lockAllConfigurations() }`) and `gradle/verification-metadata.xml` checksums and signatures (CWE-1104 · V15.2.4 · A03:2025).
- In CI, run OWASP Dependency-Check, OSV-Scanner or Snyk and fail on high/critical. Generate a CycloneDX SBOM (`cyclonedx-maven-plugin`, `org.cyclonedx.bom`) (V15.1.2 · V15.2.1).
- Ban known-dangerous artifacts: `log4j:log4j` 1.x, `commons-collections` < 3.2.2, `xstream` < 1.4.20, and SnakeYAML < 2.0. Ban them in the Enforcer `bannedDependencies` rule.
- Run on a supported LTS JDK (17/21/25) and keep it patched. Never commit `application-prod.yml` with secrets; use `${ENV_VAR}` placeholders, Spring Cloud Vault or a secrets manager (CWE-798 · V13.3.1).
- Disable `spring.devtools` in production artifacts, and keep `spring.h2.console.enabled=false` (V13.4.2).

## Secure snippets

Hardened DOM parser (JAVA-03):
```java
static DocumentBuilder safeBuilder() throws ParserConfigurationException {
    DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
    f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    f.setFeature("http://xml.org/sax/features/external-general-entities", false);
    f.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
    f.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
    f.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    f.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
    f.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
    f.setXIncludeAware(false);
    f.setExpandEntityReferences(false);
    return f.newDocumentBuilder();
}
```

Spring Security filter chain with deny by default and method security (JAVA-11):
```java
@Configuration @EnableWebSecurity @EnableMethodSecurity
class SecurityConfig {
  @Bean SecurityFilterChain api(HttpSecurity http) throws Exception {
    http.authorizeHttpRequests(a -> a
            .requestMatchers("/actuator/health", "/public/**").permitAll()
            .requestMatchers("/admin/**").hasRole("ADMIN")
            .anyRequest().authenticated())
        .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))
        .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        .csrf(c -> c.disable()) // OK only because the API is stateless and uses bearer tokens, no cookies
        .headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives("default-src 'none'; frame-ancestors 'none'")));
    return http.build();
  }
  @Bean PasswordEncoder passwordEncoder() { return PasswordEncoderFactories.createDelegatingPasswordEncoder(); }
}
```

Validated DTO, parameterized JPQL and an ownership check (JAVA-01, JAVA-02):
```java
public record RenameReq(@NotBlank @Size(max = 200) String title) {}

@PatchMapping("/docs/{id}")
public DocView rename(@PathVariable UUID id, @Valid @RequestBody RenameReq req, @AuthenticationPrincipal Jwt jwt) {
    Doc d = em.createQuery("select d from Doc d where d.id = :id and d.ownerId = :owner", Doc.class)
              .setParameter("id", id).setParameter("owner", jwt.getSubject())
              .getResultStream().findFirst().orElseThrow(NotFoundException::new);
    d.setTitle(req.title());            // copy allowed fields only
    return DocView.from(d);             // minimal response DTO
}
```

Deserialization allowlist, process execution, randomness and AES-GCM (JAVA-04, JAVA-07, JAVA-08, JAVA-09):
```java
ObjectInputFilter filter = ObjectInputFilter.rejectUndecidedClass(   // Java 17+
    ObjectInputFilter.Config.createFilter("com.example.dto.*;java.lang.*;java.util.*;maxdepth=10;maxbytes=65536;!*"));
ois.setObjectInputFilter(filter);

Process p = new ProcessBuilder(List.of("/usr/bin/pdftotext", "--", path.toString(), "-"))
    .redirectErrorStream(true).start();

SecureRandom rng = new SecureRandom();
byte[] tok = new byte[32]; rng.nextBytes(tok);
String token = Base64.getUrlEncoder().withoutPadding().encodeToString(tok);

byte[] iv = new byte[12]; rng.nextBytes(iv);
Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
byte[] ct = c.doFinal(plaintext);       // store iv || ct
```

Path containment and a safe SpEL context (JAVA-05, JAVA-12):
```java
private static final Path BASE = Path.of("/srv/files").toAbsolutePath().normalize();
static Path safeResolve(String name) throws IOException {
    Path p = BASE.resolve(name).normalize();
    if (!p.startsWith(BASE)) throw new SecurityException("path escapes base");
    return p;                           // also check p.toRealPath() if symlinks may exist
}
EvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
Object v = FIXED_EXPRESSION.getValue(ctx, rootObject); // FIXED_EXPRESSION is a compile-time constant
```

Kotlin and Ktor (JAVA-02, JAVA-11):
```kotlin
// Exposed: bound parameter, not "$name" interpolation
val rows = Users.selectAll().where { Users.email eq email }.toList()

fun Application.security() {
    install(Authentication) {
        jwt("api") {
            verifier(JWT.require(Algorithm.RSA256(publicKey, null))
                .withIssuer(cfg.issuer).withAudience(cfg.audience).build())
            validate { c -> if (c.payload.subject != null) JWTPrincipal(c.payload) else null }
        }
    }
    install(CORS) { allowHost("app.example", schemes = listOf("https")) }
    routing { authenticate("api") { route("/api") { /* handlers check ownership */ } } }
}
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/Java_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Java_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Injection_Prevention_in_Java_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Injection_Prevention_in_Java_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Bean_Validation_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Bean_Validation_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Mass_Assignment_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Mass_Assignment_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Server_Side_Template_Injection_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Cryptographic_Storage_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Cryptographic_Storage_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/](../vendor/owasp-asvs-5.0/5.0/en/) · [../vendor/owasp-top10/2025/docs/en/](../vendor/owasp-top10/2025/docs/en/)
- https://find-sec-bugs.github.io/bugs.htm · https://codeql.github.com/codeql-query-help/java/ · https://semgrep.dev/p/java
- https://docs.spring.io/spring-security/reference/ · https://ktor.io/docs/server-auth.html
