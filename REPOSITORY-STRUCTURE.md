# Repository structure

This scaffold mirrors the module boundaries in `docs/LLD.md`.

- `core/*`: pure Kotlin/JVM modules; no Android dependencies.
- `android/*`: Android application, platform adapters, domain layer, and feature modules.
- `backend/authority`: Ktor service and PostgreSQL integration.
- `demo-site`: synthetic login target for Autofill and end-to-end demonstrations.
- `docs/`: requirements, architecture, security, format, and test documentation.

The directories are placeholders, not implemented Gradle modules yet. Add each module to
`settings.gradle.kts` when its Gradle build files are created. Keep the dependency direction
and restrictions in `docs/LLD.md` intact.
