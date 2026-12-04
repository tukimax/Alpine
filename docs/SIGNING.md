# Signing the release APK

The signed APK is built by `.github/workflows/release.yml` (manual run: **Actions →
Release → Run workflow**). The job fails unless all signing secrets are set.

## Secrets (repository → Settings → Secrets and variables → Actions)

| Secret | Value |
| --- | --- |
| `KEYSTORE_BASE64` | the whole keystore file, base64-encoded in one line |
| `ALIAS` | the key alias, `alpine` for the key in this repo |
| `STOREPASS` | the keystore (and key) password |
| `KEYPASS` | the key password; for the PKCS12 keystore used here it is the same as `STOREPASS` (can be left out) |

`app/build.gradle.kts` reads `KEYSTORE_PASSWORD` (= `STOREPASS`), `KEY_ALIAS`
(= `ALIAS`) and `KEY_PASSWORD` (= `KEYPASS`) and signs only when
`app/redt-release.jks` exists; the workflow decodes it from `KEYSTORE_BASE64`
and checks it with `keytool` before the build.

## The keystore in this repo

`app/redt-release.jks` is a PKCS12 keystore with the alias `alpine`
(RSA 4096, valid for 10000 days). The keystore and its base64 copy
(`KEYSTORE_BASE64.txt`) are git-ignored; only `KEYSTORE_BASE64` as a GitHub
secret must carry it.

**Keep the keystore and its password safe.** Android refuses to update an
installed app with an APK signed by a different key; losing the keystore means
a new package name (or an uninstall) for every user.

## Creating a replacement key

```sh
keytool -genkeypair -v -keystore app/redt-release.jks -storetype PKCS12 \
  -alias alpine -keyalg RSA -keysize 4096 -validity 10000 \
  -dname "CN=Alpine Linux, OU=Mobile, O=Alpine, L=Jakarta, ST=Jakarta, C=ID"
base64 -w0 app/redt-release.jks > KEYSTORE_BASE64.txt
```

Copy the content of `KEYSTORE_BASE64.txt` into the `KEYSTORE_BASE64` secret and
set `STOREPASS`/`KEYPASS` to the chosen password.
