# SQL (application queries, stored procedures, database privileges)

Scope: SQL written in or called from application code (PostgreSQL, MySQL/MariaDB, SQL Server, Oracle, SQLite), including ORM raw-query escape hatches, stored procedures, DB accounts and row-level security. Language-specific details are in the other `languages/*.md` files.

## TL;DR rules

- **SQL-01** Send every value as a bound parameter (`?`, `$1`, `:name`, `@p`). Never build SQL by concatenation, `format`/`sprintf`/f-strings/template literals, or string interpolation, even for "trusted" or numeric values. `CWE-89 · ASVS 5.0 V1.2.4 · OWASP A05:2025`
- **SQL-02** Identifiers (table/column names, `ORDER BY` column, `ASC/DESC`) cannot be bound. Map user input through a hard-coded allow-list. Use driver identifier quoting (`sql.Identifier`, `quote_ident`, `QUOTENAME`) only on top of an allow-list. `CWE-89`
- **SQL-03** Treat ORM raw APIs as plain SQL: `raw`, `text`, `$queryRawUnsafe`, `FromSqlRaw`, `whereRaw`, `Arel.sql`, `knex.raw`, `sql_query`, GORM `Raw`/`Where(string)`. Pass values only through their binding arguments. `CWE-89`
- **SQL-04** Dynamic SQL inside stored procedures must also be parameterised: `sp_executesql` with params (T-SQL), `EXECUTE ... USING` (PL/pgSQL), `EXECUTE IMMEDIATE ... USING` (Oracle), `PREPARE ... EXECUTE ... USING` (MySQL). A stored procedure that concatenates is still injectable. `CWE-89`
- **SQL-05** `IN (...)` lists: generate one placeholder per item (capped), or bind an array (`= ANY($1)` in PostgreSQL). Never `join(",")` values into the SQL text. `CWE-89`
- **SQL-06** In `LIKE`, bind the pattern and escape `%`, `_` and the escape character in user input (`LIKE ? ESCAPE '\'`). `CWE-89 · CWE-400`
- **SQL-07** The application connects with a least-privilege role: DML on its own schema only, no DDL, no superuser/`dbo`/`root`/`SUPER`/`FILE`, and no `BYPASSRLS`. Migrations run under a separate role. `CWE-250 · CWE-272 · ASVS 5.0 V13.2.2`
- **SQL-08** Multi-tenant data: scope every query by tenant/owner taken from the authenticated session, never from the request body. Add database row-level security (RLS) as defence in depth. `CWE-639 · ASVS 5.0 V8.2.2, V8.4.1 · OWASP A01:2025`
- **SQL-09** With RLS, use `ENABLE` **and** `FORCE ROW LEVEL SECURITY`. Set the tenant per transaction (`SET LOCAL` / `set_config(..., true)`) so a pooled connection never leaks context to the next request. `CWE-639 · ASVS 5.0 V8.4.1`
- **SQL-10** `SECURITY DEFINER` functions (PostgreSQL) must pin `SET search_path = pg_catalog, pg_temp` and qualify object names. `REVOKE EXECUTE ... FROM PUBLIC`, then grant only to the intended roles. `CWE-427 · CWE-269`
- **SQL-11** Never return raw DB errors (SQL text, constraint names, stack traces) to clients. Log them server-side and return a generic error. `CWE-209 · ASVS 5.0 V16.5.1`
- **SQL-12** Bound resource use: `statement_timeout`/`lock_timeout` (PG), `MAX_EXECUTION_TIME` (MySQL), query `LIMIT` with a server-enforced maximum page size, and pool size limits. `CWE-400 · CWE-770 · ASVS 5.0 V15.2.2 · API4:2023`
- **SQL-13** Encrypt connections and verify the server: `sslmode=verify-full` (PG), `ssl-mode=VERIFY_IDENTITY` (MySQL), `Encrypt=True;TrustServerCertificate=False` (SQL Server). `CWE-319 · CWE-295 · ASVS 5.0 V12.3.1, V12.3.2`
- **SQL-14** Keep DB credentials in a secret manager or use IAM/managed identity auth. No credentials in source, connection strings in repos, or default accounts (`sa`, `root`, `postgres`) with passwords. `CWE-798 · ASVS 5.0 V13.3.1, V13.2.3`
- **SQL-15** Values read back from the DB are untrusted too (second-order injection). Parameterise them like user input when you reuse them in another query. `CWE-89`

## Dangerous APIs → safe alternatives

**Parameter binding by driver**

| Stack | Don't (insecure) | Do (secure) |
|---|---|---|
| Python DB-API (psycopg) | `cur.execute(f"... WHERE id = {id}")` | `cur.execute("... WHERE id = %s", (id,))` |
| Python sqlite3 | `cur.execute("... '" + n + "'")` | `cur.execute("... WHERE n = ?", (n,))` |
| SQLAlchemy | `conn.execute(text(f"... {x}"))` | `conn.execute(text("... WHERE x = :x"), {"x": x})` or Core/ORM expressions |
| Java JDBC | `stmt.executeQuery("..." + x)` | `PreparedStatement ps = c.prepareStatement("... = ?"); ps.setString(1, x);` |
| JPA/Hibernate | `em.createQuery("... '" + x + "'")` | `em.createQuery("... = :x").setParameter("x", x)` |
| Node `pg` | ``client.query(`... ${id}`)`` | `client.query('... WHERE id = $1', [id])` |
| Node `mysql2` | `conn.query("... " + id)` | `conn.execute('... WHERE id = ?', [id])` |
| Go `database/sql` | `db.Query(fmt.Sprintf("... %s", x))` | `db.QueryContext(ctx, "... WHERE x = $1", x)` |
| .NET | `new SqlCommand("..." + x)`, `FromSqlRaw($"...{x}")` | `cmd.Parameters.Add("@x", SqlDbType.NVarChar, 50).Value = x;` / `FromSql($"... {x}")` |
| PHP PDO | `$pdo->query("... $x")` | `$pdo->prepare('... = ?')->execute([$x])` with `ATTR_EMULATE_PREPARES=false` |
| Ruby ActiveRecord | `where("x = '#{x}'")` | `where(x: x)` / `where("x = ?", x)` |
| Rust SQLx | `query(&format!("... {x}"))` | `sqlx::query!("... WHERE x = $1", x)` |

**ORM escape hatches**

| ORM | Raw API (review point) | Safe form |
|---|---|---|
| Django | `.raw()`, `.extra()`, `RawSQL`, `cursor.execute` | `.raw("... %s", [x])`, `RawSQL("... %s", (x,))`; avoid `.extra()` |
| Prisma | `$queryRawUnsafe`, `$executeRawUnsafe`, `Prisma.raw()` | `` $queryRaw`... WHERE id = ${id}` `` (tagged template binds), `Prisma.sql` |
| Sequelize | `sequelize.query("..." + x)`, `literal()` | `sequelize.query("... = :x", { replacements: { x } })` or `bind` |
| TypeORM | `query("..." + x)`, `.where("x = " + x)` | `.where("u.x = :x", { x })`, `query("... = $1", [x])` |
| Knex | `knex.raw("..." + x)`, `whereRaw` concatenation | `knex.raw("?? = ?", [col, x])` (`??` = identifier; still allow-list `col`) |
| Hibernate | `createNativeQuery(str)` concatenation, HQL concatenation | `setParameter`, Criteria API |
| GORM | `db.Where(fmt.Sprintf(...))`, `db.Order(userInput)`, `db.Raw(str)` | `db.Where("name = ?", n)`, `Order` from allow-list |
| EF Core | `FromSqlRaw`, `ExecuteSqlRaw`, `SqlQueryRaw` with interpolation | `FromSql($"...")`, `ExecuteSql($"...")` |
| Laravel | `DB::raw`, `whereRaw`, `orderByRaw`, `selectRaw` | Bindings array as the 2nd argument |
| Rails | `find_by_sql`, `Arel.sql`, `order(str)`, `pluck(str)` | Hash conditions, `?` placeholders, allow-list |
| Diesel | `sql_query`, `dsl::sql` | `.bind::<Type, _>(v)` / DSL |

**Dynamic identifiers and stored procedures**

| Don't (insecure) | Do (secure) | Why / CWE |
|---|---|---|
| `"ORDER BY " + req.sort` | `ORDER BY ${ {name:'name',date:'created_at'}[req.sort] ?? 'id' }` | Identifier injection · CWE-89 |
| T-SQL `EXEC('SELECT ... WHERE n = ''' + @n + '''')` | `EXEC sp_executesql N'SELECT ... WHERE n = @n', N'@n nvarchar(100)', @n = @n;` | CWE-89 |
| T-SQL `'SELECT * FROM ' + @tbl` | Allow-list check against `sys.tables`, then `QUOTENAME(@tbl)` | CWE-89 |
| PL/pgSQL `EXECUTE 'SELECT ... ' \|\| p_name` | `EXECUTE format('SELECT ... FROM %I WHERE n = $1', p_tbl) USING p_name` | `%I` quotes identifiers; `USING` binds · CWE-89 |
| Oracle `EXECUTE IMMEDIATE 'DELETE ... ' \|\| v` | `EXECUTE IMMEDIATE 'DELETE FROM t WHERE id = :1' USING v`; `DBMS_ASSERT.SIMPLE_SQL_NAME` for identifiers | CWE-89 |
| MySQL `SET @s = CONCAT('... ', p); PREPARE s FROM @s;` | `PREPARE s FROM 'SELECT ... WHERE id = ?'; EXECUTE s USING @id;` | CWE-89 |
| `WHERE id IN (" + ids.join(",") + ")"` | PG: `WHERE id = ANY($1::bigint[])`; others: N placeholders (capped) | CWE-89 |
| `LIKE '%" + q + "%'` | `LIKE ? ESCAPE '\'` with `q` escaped for `\ % _` | CWE-89, wildcard DoS |
| `SECURITY DEFINER` function without `search_path` | `... SECURITY DEFINER SET search_path = pg_catalog, pg_temp` | Object hijack · CWE-427 |
| App connects as `postgres`/`sa`/`root` | Dedicated `app_rw` role with table-level grants | CWE-250 |

## Framework specifics

**Least-privilege roles (PostgreSQL example)**
```sql
CREATE ROLE app_owner NOLOGIN;                      -- owns schema objects; used by migrations
CREATE ROLE app_rw LOGIN PASSWORD NULL;             -- runtime role; auth via IAM/cert/secret manager
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON DATABASE appdb FROM PUBLIC;
GRANT CONNECT ON DATABASE appdb TO app_rw;
GRANT USAGE ON SCHEMA app TO app_rw;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA app TO app_rw;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA app TO app_rw;
ALTER DEFAULT PRIVILEGES FOR ROLE app_owner IN SCHEMA app
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_rw;
ALTER ROLE app_rw SET statement_timeout = '5s';
```
Use separate read-only roles for reporting. Revoke `DELETE` where the app soft-deletes. Revoke `UPDATE` on audit tables.

**Row-level security (PostgreSQL)**
- Superusers and `BYPASSRLS` roles always bypass RLS. The table owner bypasses it unless `FORCE ROW LEVEL SECURITY` is set. Run the app as a non-owner, non-superuser role.
- Set the tenant inside the transaction: `SELECT set_config('app.tenant_id', $1, true)`. The `true` (local) resets it at transaction end, which keeps pooled connections safe.
- Put `WITH CHECK` on policies so inserts/updates can't write rows into another tenant.

**SQL Server**: RLS via `CREATE SECURITY POLICY` + an inline predicate function reading `SESSION_CONTEXT(N'TenantId')`, set with `sp_set_session_context @key=N'TenantId', @value=@t, @read_only=1`. Contained DB users, no `db_owner` for apps. `EXECUTE AS` modules need the same review as `SECURITY DEFINER`.

**MySQL/MariaDB**: grant only on `appdb.*`. Never grant `FILE`, `SUPER`, `PROCESS` or `GRANT OPTION`. Set `local_infile=0` and `secure_file_priv` to a dedicated directory or `NULL`. Use `sql_mode` with `STRICT_ALL_TABLES`. Prefer server-side prepares (`mysql2` `execute`, PDO with emulation off).

**SQLite**: open untrusted DB files read-only with `SQLITE_DBCONFIG_DEFENSIVE`, and disable `load_extension`.

**Auditing**: log authentication, privilege changes and DDL (`pgaudit`, SQL Server Audit, MySQL audit plugin). Ship logs off-host. Never log full bound parameter values for sensitive tables. `ASVS 5.0 V16.3.3, V16.2.5`

## What scanners flag (write code that passes)

Semgrep (`p/sql-injection` plus language packs), CodeQL (`*/sql-injection` queries such as `py/sql-injection`, `js/sql-injection`, `java/sql-injection`, `go/sql-injection`, `cs/sql-injection`, `rb/sql-injection`), Bandit B608, gosec G201/G202, SonarQube and Brakeman/Psalm flag the following. Don't write:
- SQL built by `+`, `||`, `.format`, `%`, f-strings, template literals, `fmt.Sprintf`, `String.format`, `concat`, `$"..."`, or `"#{}"` that reaches `execute`/`query`/`raw`.
- User input passed to `ORDER BY`, `LIMIT`, table/column positions or `Arel.sql`/`DB::raw`/`literal()` without an allow-list.
- Raw ORM APIs whose names end in `Unsafe`/`Raw` with a non-constant string.
- Connection strings with literal passwords, `sslmode=disable`/`require` (no verification), `TrustServerCertificate=True`.
- Grants to `PUBLIC`, `GRANT ALL`, apps connecting as superuser (IaC/DB linters such as `squawk`, `sqlfluff` rules, cloud CSPM).

## Dependency & config hygiene

- Keep DB drivers and ORMs patched; several CVEs have been in driver-side escaping (emulated prepares). Prefer server-side prepared statements. `ASVS 5.0 V15.2.1`
- Version-control migrations and review them like code. They run as the privileged role.
- Encrypt backups and restrict who can read them. Test restore. Don't copy production data to dev without masking. `ASVS 5.0 V14.2.7`
- Rotate DB credentials automatically (Vault dynamic secrets / cloud IAM auth). `ASVS 5.0 V13.3.4`
- Use database-level encryption at rest. Apply column-level/app-level encryption for high-sensitivity fields. `ASVS 5.0 V14.2.4`

## Secure snippets

Allow-listed dynamic sort + array `IN` (Node `pg`):
```js
const SORT = { name: 'name', created: 'created_at' };
const DIR = { asc: 'ASC', desc: 'DESC' };
const col = SORT[req.query.sort] ?? 'id';
const dir = DIR[req.query.dir] ?? 'ASC';   // col/dir only ever come from these maps
const ids = (req.body.ids ?? []).slice(0, 100).map(Number).filter(Number.isSafeInteger);
const { rows } = await pool.query(
  `SELECT id, name FROM app.items WHERE tenant_id = $1 AND id = ANY($2::bigint[]) ORDER BY ${col} ${dir} LIMIT 100`,
  [session.tenantId, ids],
);
```

PL/pgSQL dynamic SQL done safely:
```sql
CREATE FUNCTION app.count_rows(p_table text, p_status text) RETURNS bigint
LANGUAGE plpgsql SECURITY INVOKER SET search_path = pg_catalog, pg_temp AS $$
DECLARE n bigint;
BEGIN
  IF p_table NOT IN ('orders', 'invoices') THEN RAISE EXCEPTION 'table not allowed'; END IF;
  EXECUTE format('SELECT count(*) FROM app.%I WHERE status = $1', p_table) INTO n USING p_status;
  RETURN n;
END $$;
REVOKE EXECUTE ON FUNCTION app.count_rows(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app.count_rows(text, text) TO app_rw;
```

Tenant isolation with RLS:
```sql
ALTER TABLE app.orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.orders FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON app.orders
  USING (tenant_id = current_setting('app.tenant_id', true)::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true)::uuid);
-- per request, inside the transaction:
-- BEGIN; SELECT set_config('app.tenant_id', $1, true); ...queries...; COMMIT;
```

T-SQL parameterised dynamic SQL:
```sql
DECLARE @sql nvarchar(max) = N'SELECT id, name FROM dbo.Customers WHERE country = @c ORDER BY '
  + CASE @sort WHEN N'name' THEN N'name' WHEN N'created' THEN N'created_at' ELSE N'id' END;
EXEC sys.sp_executesql @sql, N'@c nchar(2)', @c = @country;
```

## References

- [../vendor/owasp-cheatsheets/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Query_Parameterization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Database_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Database_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Injection_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Injection_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md)
- PostgreSQL RLS: https://www.postgresql.org/docs/current/ddl-rowsecurity.html · SECURITY DEFINER: https://www.postgresql.org/docs/current/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY · SQL Server RLS: https://learn.microsoft.com/sql/relational-databases/security/row-level-security
