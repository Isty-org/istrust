# Third-party notices

The [MIT license](LICENSE) covers project code. Bundled resources retain
their own notices and conditions. Preserve the following files with the
corresponding resources when redistributing the application.

## Bundled resources

The default theme includes the [Istrust symbol](app/static/istrust-mark.svg)
and a local [Isty logo](app/static/isty-logo.svg) linking to the project creator.
Isty has authorized use of its logo in the default Istrust theme.
To use your own identity, see [operator configuration](docs/operator-configuration.md).

| Resource | Credit and origin | Terms |
| --- | --- | --- |
| [Onest](app/static/fonts/Onest-variable.ttf) | The Onest Project Authors, 2021. The local file matches the [Google Fonts source](https://github.com/google/fonts/blob/4c1db3aec83c67dd223dd82a68c039cab30917a9/ofl/onest/Onest%5Bwght%5D.ttf). | [SIL Open Font License 1.1](app/static/fonts/OFL.txt) |
| [JetBrains Mono](app/static/fonts/JetBrainsMono-variable.woff2) | The JetBrains Mono Project Authors, 2020. The local file matches the [JetBrains webfont](https://github.com/JetBrains/JetBrainsMono/blob/19371302b95d218af43299bce79ddbddd0bc364d/fonts/webfonts/JetBrainsMono%5Bwght%5D.woff2). | [SIL Open Font License 1.1](app/static/fonts/JetBrainsMono-OFL.txt) |
| [Common password digests](app/data/django-6.0-v1.sha256bin) | Django Software Foundation and individual contributors. The [offline builder](app/scripts/password_blocklist.py) normalizes and deduplicates the [pinned Django data](https://github.com/django/django/blob/36b5f39d9372147f0e758f590e35ee2b2bc317dd/django/contrib/auth/common-passwords.txt.gz) and stores 19,640 SHA-256 digests. | [Django BSD license](app/data/LICENSE-Django) |

Use these SHA-256 values to identify the included files.

| File | SHA-256 |
| --- | --- |
| `Onest-variable.ttf` | `966c5c29b4755da84b6854d5c21dd4eaa2420225d0e9874de602de176d4a9f31` |
| `JetBrainsMono-variable.woff2` | `31ec365b93e4bad6f202ce23352a56d01ca4462b2afc782ed2cf6fa42ca9ac0e` |
| `django-6.0-v1.sha256bin` | `6881187668ff9c19f9b87b394c5d1703bea75966fae6669c1972717129d0818f` |

## Redistributing an image

* Keep upstream notices and review the exact image inventory, including
  the [Python base image](Dockerfile), operating system packages and native
  libraries shipped inside wheels. The table below covers Python distributions.
* Check the source availability and replacement terms for
  [Psycopg](https://github.com/psycopg/psycopg)
  and its binary package under [LGPL 3.0](https://www.gnu.org/licenses/lgpl-3.0.html).
  Keep the [Public Suffix List](https://publicsuffix.org/list/) notice with the
  data supplied by `publicsuffixlist` and review [MPL 2.0](https://mozilla.org/MPL/2.0/)
  source obligations for covered files.
* The [local demonstration](compose.yaml) pulls PostgreSQL, Redis and Mailpit
  separately. Check the actual image digests and terms if you redistribute
  these services. The Python Redis client and the Redis server have separate
  licenses.

## Locked Python distributions

The table covers every distinct release in [requirements.lock](requirements.lock)
and [requirements-dev.lock](requirements-dev.lock), including platform-specific
entries. Runtime lists the packages in the first file. Build/test lists
additions in the second. Direct dependencies are declared in
[pyproject.toml](pyproject.toml), including the development extra. A platform
may install only a subset. The release links identify the package sources.

The license column summarizes wheel declarations and accompanying notices.
The Emscripten-only `httpx2-jsfetch` entry uses its PyPI declaration.
For `qrcode`, retain the MIT notice for the original port alongside the BSD
terms. Check the complete upstream notices for bundled components.

<!-- locked Python distributions -->
| Release on PyPI | Dependency | License |
| --- | --- | --- |
| [alembic 1.19.1](https://pypi.org/project/alembic/1.19.1/) | Runtime direct | MIT |
| [annotated-doc 0.0.5](https://pypi.org/project/annotated-doc/0.0.5/) | Runtime transitive | MIT |
| [annotated-types 0.8.0](https://pypi.org/project/annotated-types/0.8.0/) | Runtime transitive | MIT |
| [anyio 4.14.2](https://pypi.org/project/anyio/4.14.2/) | Runtime transitive | MIT |
| [argon2-cffi 25.1.0](https://pypi.org/project/argon2-cffi/25.1.0/) | Runtime direct | MIT |
| [argon2-cffi-bindings 26.1.0](https://pypi.org/project/argon2-cffi-bindings/26.1.0/) | Runtime transitive | MIT |
| [ast-serialize 0.8.0](https://pypi.org/project/ast-serialize/0.8.0/) | Build/test transitive | MIT |
| [boolean-py 5.0](https://pypi.org/project/boolean-py/5.0/) | Build/test transitive | BSD-2-Clause |
| [cachecontrol 0.14.4](https://pypi.org/project/cachecontrol/0.14.4/) | Build/test transitive | Apache-2.0 |
| [cbor2 6.1.4](https://pypi.org/project/cbor2/6.1.4/) | Runtime transitive | MIT |
| [certifi 2026.10.19](https://pypi.org/project/certifi/2026.10.19/) | Build/test transitive | MPL-2.0 |
| [cffi 2.1.1](https://pypi.org/project/cffi/2.1.1/) | Runtime transitive | MIT-0 |
| [charset-normalizer 3.5.1](https://pypi.org/project/charset-normalizer/3.5.1/) | Build/test transitive | MIT |
| [click 8.5.0](https://pypi.org/project/click/8.5.0/) | Runtime transitive | BSD-3-Clause |
| [colorama 0.4.6](https://pypi.org/project/colorama/0.4.6/) | Runtime transitive | BSD-3-Clause |
| [cryptography 50.0.1](https://pypi.org/project/cryptography/50.0.1/) | Runtime direct | Apache-2.0 OR BSD-3-Clause |
| [cyclonedx-python-lib 11.12.0](https://pypi.org/project/cyclonedx-python-lib/11.12.0/) | Build/test transitive | Apache-2.0 |
| [defusedxml 0.7.1](https://pypi.org/project/defusedxml/0.7.1/) | Build/test transitive | PSF-2.0 |
| [dnspython 2.9.2](https://pypi.org/project/dnspython/2.9.2/) | Runtime transitive | ISC |
| [email-validator 2.3.0](https://pypi.org/project/email-validator/2.3.0/) | Runtime direct | Unlicense |
| [fastapi 0.141.1](https://pypi.org/project/fastapi/0.141.1/) | Runtime direct | MIT |
| [filelock 4.3.3](https://pypi.org/project/filelock/4.3.3/) | Build/test transitive | MIT |
| [greenlet 3.5.5](https://pypi.org/project/greenlet/3.5.5/) | Runtime transitive | MIT AND PSF-2.0 |
| [h11 0.16.0](https://pypi.org/project/h11/0.16.0/) | Runtime transitive | MIT |
| [httpcore2 2.13.1](https://pypi.org/project/httpcore2/2.13.1/) | Build/test transitive | BSD-3-Clause |
| [httptools 0.8.0](https://pypi.org/project/httptools/0.8.0/) | Runtime transitive | MIT |
| [httpx2 2.13.1](https://pypi.org/project/httpx2/2.13.1/) | Build/test direct | BSD-3-Clause |
| [httpx2-jsfetch 1.0](https://pypi.org/project/httpx2-jsfetch/1.0/) | Build/test transitive | BSD-3-Clause |
| [idna 3.19](https://pypi.org/project/idna/3.19/) | Runtime transitive | BSD-3-Clause |
| [iniconfig 2.3.0](https://pypi.org/project/iniconfig/2.3.0/) | Build/test transitive | MIT |
| [isodate 0.7.2](https://pypi.org/project/isodate/0.7.2/) | Runtime transitive | BSD-3-Clause |
| [itsdangerous 2.2.0](https://pypi.org/project/itsdangerous/2.2.0/) | Runtime direct | BSD-3-Clause |
| [jinja2 3.1.6](https://pypi.org/project/jinja2/3.1.6/) | Runtime direct | BSD-3-Clause |
| [librt 0.15.0](https://pypi.org/project/librt/0.15.0/) | Build/test transitive | MIT |
| [license-expression 30.4.4](https://pypi.org/project/license-expression/30.4.4/) | Build/test transitive | Apache-2.0 |
| [lxml 6.1.2](https://pypi.org/project/lxml/6.1.2/) | Runtime transitive | BSD-3-Clause |
| [mako 1.4.1](https://pypi.org/project/mako/1.4.1/) | Runtime transitive | MIT |
| [markdown-it-py 4.2.0](https://pypi.org/project/markdown-it-py/4.2.0/) | Build/test transitive | MIT |
| [markupsafe 3.0.3](https://pypi.org/project/markupsafe/3.0.3/) | Runtime transitive | BSD-3-Clause |
| [maxminddb 3.2.0](https://pypi.org/project/maxminddb/3.2.0/) | Runtime direct | Apache-2.0 |
| [mdurl 0.1.2](https://pypi.org/project/mdurl/0.1.2/) | Build/test transitive | MIT |
| [msgpack 1.2.3](https://pypi.org/project/msgpack/1.2.3/) | Build/test transitive | Apache-2.0 |
| [mypy 2.3.1](https://pypi.org/project/mypy/2.3.1/) | Build/test direct | MIT |
| [mypy-extensions 1.1.0](https://pypi.org/project/mypy-extensions/1.1.0/) | Build/test transitive | MIT |
| [packageurl-python 0.17.6](https://pypi.org/project/packageurl-python/0.17.6/) | Build/test transitive | MIT |
| [packaging 26.3](https://pypi.org/project/packaging/26.3/) | Build/test transitive | Apache-2.0 OR BSD-2-Clause |
| [pathspec 1.1.1](https://pypi.org/project/pathspec/1.1.1/) | Build/test transitive | MPL-2.0 |
| [pillow 13.0.0](https://pypi.org/project/pillow/13.0.0/) | Build/test direct | MIT-CMU |
| [pip 26.2.1](https://pypi.org/project/pip/26.2.1/) | Build/test transitive | MIT |
| [pip-api 0.0.34](https://pypi.org/project/pip-api/0.0.34/) | Build/test transitive | Apache-2.0 |
| [pip-audit 2.10.1](https://pypi.org/project/pip-audit/2.10.1/) | Build/test direct | Apache-2.0 |
| [pip-requirements-parser 32.0.1](https://pypi.org/project/pip-requirements-parser/32.0.1/) | Build/test transitive | MIT |
| [platformdirs 4.11.7](https://pypi.org/project/platformdirs/4.11.7/) | Build/test transitive | MIT |
| [playwright 1.62.0](https://pypi.org/project/playwright/1.62.0/) | Build/test direct | Apache-2.0 |
| [pluggy 1.6.0](https://pypi.org/project/pluggy/1.6.0/) | Build/test transitive | MIT |
| [psycopg 3.3.5](https://pypi.org/project/psycopg/3.3.5/) | Runtime direct | LGPL-3.0-only |
| [psycopg-binary 3.3.5](https://pypi.org/project/psycopg-binary/3.3.5/) | Runtime transitive | LGPL-3.0-only |
| [publicsuffixlist 1.1.2.20261209](https://pypi.org/project/publicsuffixlist/1.1.2.20261209/) | Runtime direct | MPL-2.0 |
| [py-serializable 2.1.0](https://pypi.org/project/py-serializable/2.1.0/) | Build/test transitive | Apache-2.0 |
| [pyasn1 0.6.5](https://pypi.org/project/pyasn1/0.6.5/) | Runtime transitive | BSD-2-Clause |
| [pyasn1-modules 0.4.2](https://pypi.org/project/pyasn1-modules/0.4.2/) | Runtime transitive | BSD-2-Clause |
| [pycparser 3.0](https://pypi.org/project/pycparser/3.0/) | Runtime transitive | BSD-3-Clause |
| [pydantic 2.13.5](https://pypi.org/project/pydantic/2.13.5/) | Runtime direct | MIT |
| [pydantic-core 2.46.5](https://pypi.org/project/pydantic-core/2.46.5/) | Runtime transitive | MIT |
| [pydantic-settings 2.15.0](https://pypi.org/project/pydantic-settings/2.15.0/) | Runtime direct | MIT |
| [pyee 13.0.1](https://pypi.org/project/pyee/13.0.1/) | Build/test transitive | MIT |
| [pygments 2.21.0](https://pypi.org/project/pygments/2.21.0/) | Build/test transitive | BSD-2-Clause |
| [pyjwt 2.15.1](https://pypi.org/project/pyjwt/2.15.1/) | Runtime direct | MIT |
| [pyopenssl 26.4.0](https://pypi.org/project/pyopenssl/26.4.0/) | Runtime transitive | Apache-2.0 |
| [pyotp 2.10.0](https://pypi.org/project/pyotp/2.10.0/) | Runtime direct | MIT |
| [pyparsing 3.3.2](https://pypi.org/project/pyparsing/3.3.2/) | Build/test transitive | MIT |
| [pytest 9.1.1](https://pypi.org/project/pytest/9.1.1/) | Build/test direct | MIT |
| [python-dotenv 1.2.3](https://pypi.org/project/python-dotenv/1.2.3/) | Runtime transitive | BSD-3-Clause |
| [python-multipart 0.0.32](https://pypi.org/project/python-multipart/0.0.32/) | Runtime direct | Apache-2.0 |
| [python3-saml 1.16.0](https://pypi.org/project/python3-saml/1.16.0/) | Runtime direct | MIT |
| [pyyaml 6.0.3](https://pypi.org/project/pyyaml/6.0.3/) | Runtime transitive | MIT |
| [qrcode 8.2](https://pypi.org/project/qrcode/8.2/) | Runtime direct | BSD-3-Clause AND MIT |
| [redis 8.1.0](https://pypi.org/project/redis/8.1.0/) | Runtime direct | MIT |
| [requests 2.34.2](https://pypi.org/project/requests/2.34.2/) | Build/test transitive | Apache-2.0 |
| [rich 15.0.0](https://pypi.org/project/rich/15.0.0/) | Build/test transitive | MIT |
| [ruff 0.16.5](https://pypi.org/project/ruff/0.16.5/) | Build/test direct | MIT |
| [setuptools 84.1.0](https://pypi.org/project/setuptools/84.1.0/) | Build/test direct | MIT |
| [sortedcontainers 2.4.0](https://pypi.org/project/sortedcontainers/2.4.0/) | Build/test transitive | Apache-2.0 |
| [sqlalchemy 2.0.52](https://pypi.org/project/sqlalchemy/2.0.52/) | Runtime direct | MIT |
| [starlette 1.6.0](https://pypi.org/project/starlette/1.6.0/) | Runtime transitive | BSD-3-Clause |
| [tomli 2.4.1](https://pypi.org/project/tomli/2.4.1/) | Build/test transitive | MIT |
| [tomli-w 1.2.0](https://pypi.org/project/tomli-w/1.2.0/) | Build/test transitive | MIT |
| [truststore 0.10.4](https://pypi.org/project/truststore/0.10.4/) | Build/test transitive | MIT |
| [typing-extensions 4.16.0](https://pypi.org/project/typing-extensions/4.16.0/) | Runtime transitive | PSF-2.0 |
| [typing-inspection 0.4.4](https://pypi.org/project/typing-inspection/0.4.4/) | Runtime transitive | MIT |
| [tzdata 2026.6](https://pypi.org/project/tzdata/2026.6/) | Runtime transitive | Apache-2.0 |
| [urllib3 2.8.0](https://pypi.org/project/urllib3/2.8.0/) | Build/test transitive | MIT |
| [uvicorn 0.52.4](https://pypi.org/project/uvicorn/0.52.4/) | Runtime direct | BSD-3-Clause |
| [uvloop 0.22.1](https://pypi.org/project/uvloop/0.22.1/) | Runtime transitive | MIT OR Apache-2.0 |
| [watchfiles 1.2.0](https://pypi.org/project/watchfiles/1.2.0/) | Runtime transitive | MIT |
| [webauthn 3.0.0](https://pypi.org/project/webauthn/3.0.0/) | Runtime direct | BSD-3-Clause |
| [websockets 17.1](https://pypi.org/project/websockets/17.1/) | Runtime transitive | BSD-3-Clause |
| [xmlsec 1.3.17](https://pypi.org/project/xmlsec/1.3.17/) | Runtime transitive | MIT |
| [zxing-cpp 3.1.1](https://pypi.org/project/zxing-cpp/3.1.1/) | Build/test direct | Apache-2.0 |
