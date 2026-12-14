# Deserialization and parsers

Scope: turning untrusted bytes into objects or trees. Covers native object deserialization, XML (XXE, entity expansion), YAML, JSON, archives and compression, schema validation, and parser differentials.

## TL;DR rules
- **DESER-01** **Never deserialize untrusted data with a native object format**: Java `ObjectInputStream`, .NET `BinaryFormatter`/`NetDataContractSerializer`/`SoapFormatter`/`LosFormatter`, Python `pickle`/`shelve`/`marshal`/`jsonpickle`, PHP `unserialize`, Ruby `Marshal.load`, Node `node-serialize`/`serialize-javascript` eval.
- **DESER-02** Use **data-only formats** (JSON, Protobuf, CBOR, MessagePack without extension types) bound to **explicit DTO types**, never polymorphic "any type" binding.
- **DESER-03** Disable **polymorphic type handling** from input: Jackson default typing, Json.NET `TypeNameHandling` ≠ `None`, fastjson autoType, XStream without an allow-list, SnakeYAML `Constructor`.
- **DESER-04** If native deserialization cannot be removed, use a **strict class allow-list** (Java `ObjectInputFilter`/JEP 290, `jdk.serialFilter`) *and* sign the payload (HMAC) before deserializing.
- **DESER-05** XML: **disable DTDs entirely** (`disallow-doctype-decl`), or at least external entities, external DTD loading and XInclude. Use hardened parsers (`defusedxml`).
- **DESER-06** YAML: use **safe loaders** (`yaml.safe_load`, SnakeYAML `SafeConstructor`, `YAML.safe_load` in Ruby, `js-yaml` v4 `load` with the default schema).
- **DESER-07** Validate **after parsing** against a strict schema (JSON Schema, Protobuf, XSD with external fetch off): types, required fields, `additionalProperties:false`, lengths, ranges.
- **DESER-08** Bound parser resources: maximum input size, nesting depth, number of elements and keys, string length, entity expansions, decompressed size.
- **DESER-09** Archives and compressed bodies: cap the **decompressed** size and ratio and stream-decompress with a counter (zip bombs, `Content-Encoding: gzip` bombs).
- **DESER-10** Reject duplicate JSON keys and non-standard numbers (`NaN`, huge exponents) where several parsers read the same data (parser differentials).
- **DESER-11** Signed data: verify the signature **before** parsing the payload, and parse exactly the bytes that were verified.
- **DESER-12** Keep serialization libraries patched and remove unused gadget-rich libraries (commons-collections, old Jackson/fastjson) from the classpath.
- **DESER-13** Do not store serialized objects in client-controlled places (cookies, hidden fields, ViewState without MAC). Use server-side state or signed JSON.
- **DESER-14** Run deserialization of semi-trusted data in a low-privilege, sandboxed process, and alert on deserialization exceptions.
- **DESER-15** Treat model files (`.pkl`, `.pt`, `.joblib`) as code. Load only trusted, signed models, or use `safetensors`.

## Native deserialization by language
| Language | Don't (insecure) | Do (secure) | Mapping |
|---|---|---|---|
| Java | `new ObjectInputStream(in).readObject()`; XStream default; Jackson `enableDefaultTyping()`/`@JsonTypeInfo(use=CLASS)`; Kryo with registration off; fastjson autoType | Jackson to a concrete DTO; if legacy, `ObjectInputFilter.Config.createFilter("com.example.dto.*;!*")` + `maxdepth`/`maxbytes`; XStream `allowTypes` | CWE-502 · ASVS 5.0 V1.5.2 · A08:2025 |
| .NET | `BinaryFormatter` (removed in .NET 9), `NetDataContractSerializer`, `LosFormatter`, `ObjectStateFormatter`, Json.NET `TypeNameHandling.All/Auto/Objects`, `JavaScriptSerializer` with a type resolver | `System.Text.Json` to concrete types; `TypeNameHandling.None`; if polymorphism is needed, `[JsonDerivedType]` allow-lists; ViewState MAC on | CWE-502 |
| Python | `pickle.loads`, `cPickle`, `shelve`, `marshal`, `jsonpickle.decode`, `yaml.load` (unsafe), `torch.load(weights_only=False)` | `json.loads` + Pydantic; `yaml.safe_load`; `torch.load(weights_only=True)` / `safetensors` | CWE-502 |
| PHP | `unserialize($_COOKIE[...])`; `phar://` paths passed to file functions (PHP < 8 triggers metadata unserialize) | `json_decode(..., flags: JSON_THROW_ON_ERROR)`; if needed, `unserialize($s, ['allowed_classes' => false])`; block the `phar://` wrapper | CWE-502 |
| Ruby | `Marshal.load`, `YAML.load` (Psych < 4), `Oj.load` in object mode | `JSON.parse`; `YAML.safe_load(permitted_classes: [])`; `Oj` strict mode | CWE-502 |
| Node.js | `node-serialize.unserialize`, `eval`-based revivers, `vm` as a sandbox | `JSON.parse` + schema (Zod/Ajv); `structuredClone` for trusted clones only | CWE-502, CWE-95 |
| Go | `encoding/gob` from untrusted peers into interfaces | `encoding/json` into structs; `DisallowUnknownFields()`; size-limit the reader | CWE-502 |

```java
// Legacy Java endpoint that must accept serialized objects: allow-list + limits
ObjectInputFilter filter = ObjectInputFilter.Config.createFilter(
    "maxdepth=10;maxrefs=1000;maxbytes=65536;com.example.dto.*;java.lang.*;java.util.*;!*");
try (ObjectInputStream ois = new ObjectInputStream(in)) {
    ois.setObjectInputFilter(filter);
    Object o = ois.readObject();
    if (!(o instanceof OrderDto dto)) throw new InvalidObjectException("type");
}
// Better: replace with JSON + DTO and remove ObjectInputStream entirely.
```

## XML (XXE, billion laughs, XInclude, XSLT)
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| DESER-05 | Default `DocumentBuilderFactory`, `SAXParserFactory`, `XMLInputFactory`, `TransformerFactory` | `setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)`; `XMLConstants.FEATURE_SECURE_PROCESSING`; `ACCESS_EXTERNAL_DTD=""`, `ACCESS_EXTERNAL_SCHEMA=""`, `ACCESS_EXTERNAL_STYLESHEET=""`; `setXIncludeAware(false)`; `setExpandEntityReferences(false)` | CWE-611 · ASVS 5.0 V1.5.1 · A02:2025 |
| DESER-05 | Python `xml.etree`, `minidom`, `lxml` with `resolve_entities=True` on untrusted XML | `defusedxml.ElementTree.fromstring`; lxml `XMLParser(resolve_entities=False, no_network=True, load_dtd=False, huge_tree=False)` | CWE-611, CWE-776 |
| DESER-05 | .NET `XmlDocument` with `XmlResolver` set; `DtdProcessing.Parse` | `XmlReaderSettings { DtdProcessing = Prohibit, XmlResolver = null }` (.NET ≥ 4.5.2 defaults are safe; keep them) | CWE-611 |
| DESER-05 | PHP `libxml` with `LIBXML_NOENT` / `LIBXML_DTDLOAD` | Do not pass `LIBXML_NOENT`; libxml ≥ 2.9 blocks external entities by default | CWE-611 |
| DESER-08 | Unlimited entity expansion (billion laughs / quadratic blowup) | DTDs off; entity-expansion limits (`jdk.xml.entityExpansionLimit`) | CWE-776, CWE-400 |
| DESER-05 | Apply user-supplied XSLT | Do not run untrusted XSLT; if required, secure processing on, extension functions and `document()` off | CWE-91, CWE-918 |
| DESER-05 | SAML or SOAP parsed by a generic XML parser with signature checks added later | Hardened library, DTD off, verify the signature over the exact element used | CWE-347 |

Office documents, SVG, RSS, SOAP, SAML, XLSX and DOCX all contain XML, so the same rules apply.

## YAML, JSON and other formats
| ID | Don't | Do | Why / mapping |
|---|---|---|---|
| DESER-06 | `yaml.load(s)` / `yaml.load(s, Loader=yaml.Loader)` / `yaml.unsafe_load` | `yaml.safe_load(s)` | CWE-502 |
| DESER-06 | SnakeYAML `new Yaml()` (pre-2.0 default `Constructor`) | SnakeYAML ≥ 2.0 with `new Yaml(new SafeConstructor(new LoaderOptions()))`; set `setMaxAliasesForCollections` and `setCodePointLimit` | CWE-502, CWE-776 |
| DESER-08 | YAML anchors and aliases expanding exponentially | Alias limits; reject anchors in untrusted input | CWE-776 |
| DESER-10 | Two services parse the same JSON differently (duplicate keys, big numbers, comments, BOM) | Strict RFC 8259 parsing; reject duplicate keys; parse numbers as decimal or big where relevant | CWE-436 · ASVS 5.0 V1.5.3 |
| DESER-07 | Parse to `dict`/`map[string]any` and pass it around | Bind to typed models with schema validation and unknown-field rejection | CWE-20 · ASVS 5.0 V2.2.1 |
| DESER-08 | `JSON.parse` on a 500 MB body | Body-size limit before parsing; depth limits in the parser or schema | CWE-400, CWE-674 |
| DESER-17 | JS deep-merge of parsed JSON into config objects | Reject `__proto__`/`constructor`/`prototype` keys; `Object.create(null)` | CWE-1321 · ASVS 5.0 V15.3.6 |

## Compression and archive bombs (DESER-09)
```python
import zlib
MAX_OUT = 10 * 1024 * 1024
def safe_inflate(data: bytes) -> bytes:
    d = zlib.decompressobj(wbits=47)              # auto-detect zlib/gzip
    out = d.decompress(data, MAX_OUT + 1)         # max_length caps output
    if len(out) > MAX_OUT or d.unconsumed_tail:
        raise ValueError("decompressed size limit exceeded")
    return out
```
- Apply the same caps to HTTP `Content-Encoding` request bodies, image decoders, and nested archives (→ FILE-07). CWE-409 · ASVS 5.0 V5.2.3.

## Signed and serialized client state (DESER-11/13)
| Don't | Do | Why / mapping |
|---|---|---|
| Base64-encoded serialized objects in cookies or hidden fields | Opaque ID + server state, or HMAC/AEAD-protected JSON with expiry | CWE-565, CWE-502 · A08:2025 |
| Parse, then check the signature over a re-serialization | Verify the signature over the raw bytes, then parse those bytes | CWE-347 |
| ASP.NET ViewState or JSF state without MAC or encryption | MAC on (always), encryption on, keys unique per app and rotated | CWE-642 |

## References
- [../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Deserialization_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.md), [XML_Security_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/XML_Security_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Prototype_Pollution_Prevention_Cheat_Sheet.md)
- [../vendor/owasp-cheatsheets/cheatsheets/Secure_AI_Model_Ops_Cheat_Sheet.md](../vendor/owasp-cheatsheets/cheatsheets/Secure_AI_Model_Ops_Cheat_Sheet.md)
- [../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md](../vendor/owasp-asvs-5.0/5.0/en/0x10-V1-Encoding-and-Sanitization.md) (V1.5), [0x14-V5-File-Handling.md](../vendor/owasp-asvs-5.0/5.0/en/0x14-V5-File-Handling.md)
- [../vendor/owasp-top10/2025/docs/en/A08_2025-Software_or_Data_Integrity_Failures.md](../vendor/owasp-top10/2025/docs/en/A08_2025-Software_or_Data_Integrity_Failures.md), [A02_2025-Security_Misconfiguration.md](../vendor/owasp-top10/2025/docs/en/A02_2025-Security_Misconfiguration.md)
- Java serialization filtering: https://docs.oracle.com/en/java/javase/21/core/serialization-filtering1.html · .NET BinaryFormatter migration: https://learn.microsoft.com/dotnet/standard/serialization/binaryformatter-migration-guide/
