# Informe de seguridad — Chiikawa Gaming Club

Evaluación Parcial 2 · Ciberseguridad (OCY1102)

Este informe cubre los seis criterios de la rúbrica. Todo lo descrito está implementado en `app.py`
y se puede comprobar con `pytest -q` (pruebas unitarias) y `pentest/run_pentest.py` (ataques reales con navegador).

| Criterio de la rúbrica | Dónde está |
|---|---|
| Analizar validación y sanitización en los 3 puntos de entrada | Sección 1 |
| Corregir la inyección SQL | Sección 2.1 |
| Corregir XSS y CSRF | Secciones 2.2 y 2.3 |
| Diseñar e implementar MFA | Sección 3 |
| 3 pruebas de penetración documentadas | Sección 4 y `pentest/evidencia_pentest.txt` |
| Proponer y justificar todas las correcciones | Secciones 2, 3 y 5 |

---

## 1. Análisis de validación y sanitización de los 3 puntos de entrada

**Cómo se hizo el análisis:** se siguió cada dato desde que entra por un formulario (`request.form`) hasta
donde se usa: (a) ¿se valida su forma?, (b) ¿se sanitiza?, (c) ¿llega a una consulta SQL?, (d) ¿se imprime en HTML?,
(e) ¿la petición está autenticada y es auténtica?

### Punto 1 — Login (`POST /login`, campos `username`, `password`)

| | Antes | Ahora |
|---|---|---|
| Validación | Ninguna: aceptaba cualquier texto de cualquier largo | `username` debe cumplir `^[A-Za-z0-9_]{3,32}$`; `password` no vacía y ≤ 128. Si el formato es inválido ni se consulta la base de datos |
| Sanitización | Ninguna | No se "limpia" el usuario: se **rechaza** lo que no cumple la lista blanca (más seguro que intentar arreglarlo) |
| Uso en SQL | Consulta ya parametrizada (`?`) | Igual, y además la contraseña ya no se compara en SQL sino con `check_password_hash` |
| Otras fallas | Contraseñas en texto plano; mensajes distintos pueden revelar si el usuario existe; sin límite de intentos | Hash scrypt con sal; mensaje único; bloqueo de 5 min tras 5 fallos; sesión nueva al autenticar |

### Punto 2 — Muro (`POST /muro`, campos `contenido`, `club`)

> El campo `club` (selector «Publicar como», para que cada mensaje salga con el equipo elegido y no siempre con el mismo) se agregó
> en esta misma entrega; el original solo recibía `contenido`. Se diseñó con validación desde el inicio y su columna `club`
> se agrega con una migración automática de la base de datos.

| | Antes | Ahora |
|---|---|---|
| Validación | Aceptaba mensajes vacíos o de cualquier largo | Mensaje obligatorio, máx. 280 caracteres; `club` solo puede ser uno de los 3 clubes (lista blanca), si no se usa el club actual del jugador |
| Sanitización | Ninguna | Se eliminan caracteres de control (`\x00`–`\x1f`, salvo tab y salto de línea) y se recortan espacios |
| Salida HTML | `{m['contenido']}` y `{m['autor']}` se insertaban **sin escapar** (XSS almacenado) | Todo dato proveniente de la base de datos pasa por `markupsafe.escape` antes de entrar al HTML |
| Petición | Sin verificación de origen | Token CSRF obligatorio + sesión con MFA completo |

### Punto 3 — Cambio de club (`POST /unirse-club`, campo `club`)

| | Antes | Ahora |
|---|---|---|
| Validación | Aceptaba **cualquier texto** como club (el ataque del README guardaba "Equipo Hackeado") y usaba "Sin club" por defecto | Lista blanca: si no es uno de los 3 clubes responde 400 |
| Autenticidad | Solo la cookie de sesión → vulnerable a CSRF | Token CSRF + comprobación de la cabecera `Origin` + cookie `SameSite=Lax` |
| Salida HTML | El club se imprimía sin escapar en `/perfil` | Escapado |

**Conclusión del análisis:** ningún punto validaba su entrada; la única defensa existente era la consulta parametrizada
del login. Los otros dos puntos confiaban plenamente en el cliente.

---

## 2. Correcciones y su justificación

### 2.1 Inyección SQL (A03:2021 – Injection)

- **Qué:** consultas parametrizadas en todo el código (`WHERE username = ?`), validación por lista blanca del `username`
  y contraseñas verificadas con hash.
- **Por qué:** con parámetros, la base de datos recibe el SQL y los datos por separado, de modo que `' OR '1'='1` es solo un
  texto que no coincide con ningún usuario. Es la defensa recomendada por OWASP porque elimina la causa (mezclar código y datos)
  en vez de intentar filtrar caracteres peligrosos, que siempre tiene casos que se escapan.
- **Observación importante:** el código del zip **ya traía** la consulta del login parametrizada, por lo que el ataque del README
  (`x' OR '1'='1`) ya no era reproducible. Para poder demostrar el antes/después, el script de pentest reescribe en memoria esa
  consulta como f-string (opción `--sqli-vulnerable`) y muestra que ese diseño sí cae (sección 4, P1).
- **Defensa en profundidad añadida:** como las contraseñas estaban en texto plano, una inyección o una copia de `chiikawa.db`
  las exponía todas. Ahora se guardan con scrypt + sal (`werkzeug.security`); `init_db()` migra automáticamente las existentes.

### 2.2 XSS almacenado (A03:2021 – Injection)

- **Qué:** (1) escapar con `markupsafe.escape` todo dato dinámico que se imprime (mensajes, autores, clubes, usuario);
  (2) **Content-Security-Policy** con nonce: `script-src 'nonce-…'` sin `unsafe-inline`, de modo que un `<script>` o un
  `onerror=` inyectado no se ejecuta aunque llegara a colarse; (3) cookie de sesión `HttpOnly`.
- **Por qué:** el escape es la corrección principal y actúa en el lugar correcto (la salida, donde se conoce el contexto HTML).
  Filtrar "palabras peligrosas" al guardar es frágil. La CSP es una segunda capa: si en el futuro alguien olvida un `escape()`,
  el navegador igual bloquea el script. `HttpOnly` impide que un script robe la cookie.
- **Nota de diseño:** el nonce y el token CSRF se insertan en la *plantilla* antes de añadir el contenido del usuario, así nada
  que escriba un usuario puede alterarlos.

### 2.3 CSRF (A01:2021 – Broken Access Control)

- **Qué:** token aleatorio por sesión (`secrets.token_urlsafe(32)`) en un campo oculto de **todos** los formularios, verificado
  con `hmac.compare_digest` antes de cualquier POST; verificación de `Origin` (rechaza orígenes externos y `null`); cookie
  `SameSite=Lax`; el cierre de sesión pasó de enlace GET a POST con token.
- **Por qué:** el ataque funciona porque el navegador adjunta la cookie automáticamente. El token es algo que el sitio atacante
  **no puede leer** (política same-origin), por lo que no puede fabricar un POST válido. `Origin` y `SameSite` son capas
  adicionales que no dependen de que el token se implemente bien. Se eligió una implementación propia de ~15 líneas en vez de
  Flask-WTF para no añadir dependencias; usa el mismo principio (token de sesión + comparación en tiempo constante).
- **Lección aprendida (Referrer-Policy):** la primera versión usaba `Referrer-Policy: no-referrer`. Al probar en un navegador real,
  Chrome enviaba `Origin: null` también en los formularios del propio sitio, y la comprobación de `Origin` bloqueaba hasta el login
  legítimo. Las pruebas unitarias no lo detectaban porque el cliente de pruebas de Flask no envía `Origin`. Se cambió a
  `same-origin`, que mantiene la privacidad hacia otros sitios sin romper los formularios propios.
- **Validación del dato:** además, `/unirse-club` solo acepta los 3 clubes reales, de modo que incluso una petición autenticada
  no puede guardar valores arbitrarios.

### 2.4 Otras fallas detectadas y corregidas

| Falla | Riesgo | Corrección |
|---|---|---|
| `app.secret_key` fija y visible en el código | Cualquiera con el código puede falsificar cookies de sesión | Se lee de `SECRET_KEY` o se genera aleatoria al iniciar |
| `debug=True` | La consola de Werkzeug permite **ejecutar código** en el servidor | Apagado por defecto (`FLASK_DEBUG=1` para activarlo) |
| Sin límite de intentos | Fuerza bruta de contraseñas y de códigos MFA | 5 fallos → bloqueo de 5 min, en login y en MFA |
| Sesión no se renueva al autenticar | Fijación de sesión | `session.clear()` al pasar cada etapa |
| Sesión sin vencimiento | Una sesión abandonada queda válida indefinidamente | Vence a los 30 min (`PERMANENT_SESSION_LIFETIME`) |
| Sin cabeceras de seguridad | Clickjacking, sniffing de tipos, filtración de referrer | `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`, `Cache-Control: no-store` |
| Cuerpos POST sin límite | Consumo de recursos | `MAX_CONTENT_LENGTH` = 16 KB (responde 413) |

---

## 3. Autenticación multifactor (TOTP) — diseño e implementación

**Elección del factor:** TOTP (RFC 6238), el mismo mecanismo de Google/Microsoft Authenticator. Se prefirió a SMS/correo
porque no depende de la red telefónica (riesgo de SIM swapping), no necesita infraestructura externa y funciona offline.
Implementado solo con la librería estándar (`hmac`, `hashlib`, `struct`) y verificado contra los **vectores de prueba oficiales
del RFC 6238**.

**Flujo:**

```
/login (usuario + contraseña)
   │  correcta → session["pendiente"] (¡todavía SIN sesión válida!)
   ▼
¿el jugador ya tiene secreto TOTP?
   ├─ No  → /mfa/activar: se muestra el secreto, el jugador lo agrega a su app y
   │        escribe un código para confirmar; solo entonces se guarda el secreto
   └─ Sí  → /mfa: pide el código de 6 dígitos
   ▼
código válido → session["username"] (recién aquí existe la sesión)
```

**Puntos críticos de acceso cubiertos:**

| Punto de acceso | Protección |
|---|---|
| `/login` | Primer factor; al acertar solo se concede el estado "pendiente" |
| `/mfa` y `/mfa/activar` | Segundo factor; expira a los 5 min; no se puede reenrolar si ya hay autenticador |
| `/muro`, `/perfil`, `/unirse-club` | Decorador `@login_required`: exige sesión con MFA completo. Una contraseña robada o un SQLi que pasara la etapa 1 **no** da acceso a nada |

**Decisiones de seguridad del MFA:**
- Tolerancia de ±1 paso (30 s) por desfase de reloj.
- **Anti-replay:** se guarda el último paso aceptado (`totp_ultimo`); un código ya usado no sirve de nuevo.
- Bloqueo tras 5 códigos incorrectos; el código debe cumplir `^\d{6}$`.
- El secreto de enrolamiento vive en la sesión y solo se guarda en la base cuando el jugador demuestra tener el autenticador.
- Utilidades de demostración sin teléfono: `python3 app.py --totp <SECRETO>` (al activar) y `python3 app.py --codigo <usuario>` (lee el secreto de la base de datos).

---

## 4. Pruebas de penetración documentadas

Se ejecutaron con `pentest/run_pentest.py`, que levanta la aplicación y la ataca con un navegador real (Chromium).
La salida completa, en tres versiones, está en `pentest/evidencia_pentest.txt`. Los resultados de la versión corregida se
volvieron a ejecutar sobre el código final y no cambiaron.

### P1 — SQL Injection en el login
- **Objetivo:** entrar sin conocer ninguna contraseña. **Entrada atacada:** `POST /login`.
- **Procedimiento:** enviar en usuario y contraseña tres payloads: `x' OR '1'='1`, `chiikawa' --` y `' OR 1=1 --`.
- **Resultado antes** (login como f-string, el diseño que describe el README): **VULNERABLE** — los tres payloads entran y
  llegan a `/perfil`.
- **Resultado después:** **PROTEGIDO** — los tres se rechazan (formato inválido, ni siquiera llegan a la base de datos) y el
  navegador se queda en `/login`.

### P2 — XSS almacenado en el muro
- **Objetivo:** ejecutar JavaScript en el navegador de otros jugadores. **Entrada atacada:** `POST /muro`.
- **Procedimiento:** el jugador `chiikawa` publica `<script>alert('XSS')</script>` y `<img src=x onerror=alert('XSS-img')>`;
  luego `usagi`, en otra sesión, solo visita el muro. Se registra cada `alert()` ejecutado.
- **Resultado antes:** **VULNERABLE** — se ejecutaron 5 `alert()`, incluidos 2 en la sesión de la víctima (`usagi`).
- **Resultado después:** **PROTEGIDO** — 0 alertas; el muro muestra los payloads como texto literal.

### P3 — CSRF en el cambio de club
- **Objetivo:** cambiar el club de un jugador sin que lo pida. **Entrada atacada:** `POST /unirse-club`.
- **Procedimiento:** con la víctima autenticada, se abre en otra pestaña una página atacante (otro puerto) con el formulario
  del README que se envía solo con `club=Equipo Hackeado`.
- **Resultado antes:** **VULNERABLE** — el servidor respondió 302 y el club pasó de `Equipo Usagi` a `Equipo Hackeado`.
- **Resultado después:** **PROTEGIDO** — respuesta 403 y el club no cambió. (Aquí rechazó la comprobación de `Origin`; que el
  token por sí solo también bloquea la petición lo prueban `test_csrf_unirse_club_sin_token_es_rechazado` y
  `test_csrf_token_falso_es_rechazado`.)

### Pruebas adicionales automatizadas (`pytest -q`, 72 pruebas)
Cubren los mismos ataques con más variantes (6 payloads SQLi, 4 de XSS) y además: MFA (vectores RFC 6238, replay, fuerza bruta,
acceso solo con contraseña), bloqueo de login, hash de contraseñas y su migración, cabeceras, cookies, límites de entrada y
migración de la base de datos.

### Anexo — pruebas de práctica (guías 2.2.2/2.3.2/2.4.2, laboratorio Kali + Metasploitable)

Antes de construir Chiikawa Gaming Club se practicaron las mismas tres categorías de ataque sobre el
laboratorio de las guías (Kali Linux + Metasploitable 2, objetivo `192.168.56.102`, con OWASP ZAP como proxy
de intercepción), para asegurar el procedimiento antes de aplicarlo al código propio.

**P1 — SQL Injection en DVWA** (`/dvwa/vulnerabilities/sqli/`, nivel de seguridad *low*)
- Payload: `1' OR '1'='1` en el campo *User ID*.
- Resultado: la consulta devolvió los 5 usuarios de la tabla (admin, Gordon Brown, Hack Me, Pablo Picasso, Bob
  Smith) en vez de uno solo, confirmando que la condición inyectada alteró la lógica del `WHERE`.
- Evidencia: capturas del Request/Response en OWASP ZAP con el payload y el listado completo de usuarios.

**P2 — XSS reflejado en DVWA** (`/dvwa/vulnerabilities/xss_r/`, nivel de seguridad *low*)
- Payload: `<script>alert('XSS')</script>` en el campo *What's your name?*.
- Resultado: la respuesta HTML mostró `<pre>Hello <script>alert('XSS')</script></pre>` sin escapar. Se
  comparó contra el nivel *high*, donde el mismo payload se devuelve escapado (`&lt;script&gt;`), confirmando
  que la causa es la falta de escape de salida y no otra cosa.
- Evidencia: Request/Response en ZAP, en ambos niveles de seguridad.

**P3 — Ausencia de tokens anti-CSRF** (detectada por OWASP ZAP, alerta *Absence of Anti-CSRF Tokens*)
- Procedimiento: Spider de ZAP sobre `192.168.56.102`, revisión de la alerta sistémica.
- Resultado: los formularios de TWiki (`TWiki.ManagingWebs`) y el login de DVWA usan `method="post"` sin
  ningún campo oculto de token, confirmando el hallazgo (riesgo Medium, CWE-352).
- Evidencia: detalle de la alerta en ZAP (URL, Risk, Evidence, CWE ID) y el HTML de los formularios afectados.

Estas tres pruebas se hicieron contra Metasploitable 2 (laboratorio de las guías), no contra el código propio;
se incluyen aquí como registro del procedimiento practicado antes de aplicarlo, en la Sección 4, sobre
Chiikawa Gaming Club.

---

## 5. Limitaciones conocidas (trabajo futuro)

Se dejan declaradas para que el informe sea honesto sobre el alcance:

1. **Enrolamiento MFA en el primer inicio de sesión:** quien conozca la contraseña de una cuenta *sin* MFA activado podría
   enrolar su propio autenticador antes que el dueño. En producción el alta del segundo factor se haría en un canal
   previamente verificado (invitación por correo, o administrador). Para esta app local se acepta.
2. **Secreto TOTP en texto plano en la base de datos:** lo correcto sería cifrarlo con una clave externa a la base.
3. **Límite de intentos en memoria:** se reinicia al reiniciar el servidor y no se comparte entre procesos; en producción iría
   en Redis o en la base de datos.
4. **Sin HTTPS:** la app corre en `localhost`. En producción hay que usar HTTPS y activar `COOKIE_SECURE=1`.
5. **Sesión de Flask en cookie firmada (no cifrada):** el contenido (token CSRF, secreto TOTP durante el alta) es legible por
   el propio usuario; no puede modificarse, pero tampoco es secreto frente a quien robe la cookie. Alternativa: sesiones
   del lado del servidor.
6. **La página de login muestra credenciales de prueba** (`chiikawa / sakura123`) para facilitar la evaluación; deben quitarse
   fuera del entorno académico.
7. **Prueba CSRF desde otro puerto, no otro dominio:** al ser `127.0.0.1` ambos "mismo sitio", `SameSite` no interviene; la
   defensa que se demuestra es el token/`Origin`, que es la que importa.

---

## 6. Cómo reproducir

```bash
pip install -r requirements-dev.txt          # Flask, pytest, playwright
playwright install chromium                  # solo para el pentest
pytest -q                                    # 72 pruebas
python3 pentest/run_pentest.py app.py        # ataques reales contra la versión corregida
```