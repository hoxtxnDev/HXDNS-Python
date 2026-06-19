# Contributing / Contribuir

Thank you for your interest in **hxdns**! All contributions are welcome —
code, documentation, testing, ideas.

Gracias por tu interés en **hxdns**! Todas las contribuciones son bienvenidas.

## Workflow / Flujo de trabajo

```
1. Fork the repository / Haz fork del repositorio
2. Create a branch / Crea una rama
3. Make your changes / Haz tus cambios
4. Run tests / Ejecuta las pruebas
5. Submit a Pull Request / Envía un Pull Request
```

### Step by step / Paso a paso

```bash
# 1. Fork (via GitHub UI) / Haz fork (via interfaz de GitHub)

# 2. Clone your fork / Clona tu fork
git clone https://github.com/YOUR-USERNAME/HXDNS-Python.git
cd HXDNS-Python

# 3. Create a branch / Crea una rama
git checkout -b feat/my-feature

# 4. Make changes / Haz cambios
#    - Keep code stdlib-only / Mantén solo librería estándar
#    - Add type annotations / Añade anotaciones de tipo
#    - Document in EN and ES / Documenta en EN y ES

# 5. Test / Prueba
python -m pytest tests/ -v
# or / o
python -c "import py_compile; py_compile.compile('hxdns.py', doraise=True)"

# 6. Commit and push / Haz commit y push
git add .
git commit -m "feat: description of your change"
git push origin feat/my-feature

# 7. Open a Pull Request on GitHub / Abre un PR en GitHub
```

## Branch naming / Nomenclatura de ramas

| Prefix | Purpose |
|--------|---------|
| `feat/` | New feature / Nueva funcionalidad |
| `fix/` | Bug fix / Corrección de error |
| `docs/` | Documentation / Documentación |
| `test/` | Tests / Pruebas |
| `refactor/` | Code refactoring / Refactorización |

## Code style / Estilo de código

- **stdlib only** — no external dependencies / solo librería estándar
- **Type annotations** on all functions / anotaciones de tipo en todas las funciones
- **Bilingual docstrings** (EN + ES) for new code / docstrings bilingües
- **No comments** in implementation code / sin comentarios en código de implementación
- Follow existing patterns / Sigue los patrones existentes

## Review process / Proceso de revisión

- PRs are reviewed within **72 hours**
- CI must pass (tests + syntax check)
- At least one maintainer approval required
