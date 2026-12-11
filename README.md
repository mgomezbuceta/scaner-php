# scaner-php

Detector de vulnerabilidades por análisis estático para proyectos **Laravel 11–13** y **CakePHP 4–5**.

Analiza el código PHP con un AST (`nikic/php-parser`) y sigue la entrada del usuario desde
`$request->input()`, `$this->request->getQuery()`, `$_GET`, los parámetros de las acciones de los
controladores, etc. Incluye un índice conservador de resúmenes parámetro-retorno para seguir datos
entre métodos de una misma clase, llamadas estáticas resolubles y métodos con nombre único en el
proyecto. Además revisa la configuración, los ficheros expuestos en el directorio público y las
dependencias con vulnerabilidades conocidas (API de avisos de Packagist, la misma que usa
`composer audit`).

## Requisitos

- PHP 8.3 o superior
- Composer
- Acceso a Internet para la comprobación de dependencias (se desactiva con `--sin-red`)

## Instalación

```bash
git clone git@github.com:mgomezbuceta/scaner-php.git
cd scaner-php
composer install
```

Para usarlo desde cualquier sitio:

```bash
ln -s "$PWD/bin/scaner" ~/.local/bin/scaner
```

## Uso

```bash
scaner analizar /var/www/mi-proyecto
scaner analizar /var/www/mi-proyecto --minima=alta          # solo ALTA y CRÍTICA
scaner analizar /var/www/mi-proyecto --formato=json --salida=informe.json
scaner reglas                                               # lista de reglas
```

El informe de consola agrupa los hallazgos por severidad (de CRÍTICA a BAJA) y, dentro de cada una,
por regla. Para cada hallazgo muestra el fichero y la línea, el código afectado, qué ocurre y cómo
corregirlo.

### Opciones

| Opción | Descripción |
|---|---|
| `--formato=consola\|json` | Formato del informe (por defecto: `consola`) |
| `--salida=FICHERO` | Guarda el informe en un fichero |
| `--minima=SEVERIDAD` | Oculta los hallazgos por debajo de esta severidad (`baja`, `media`, `alta`, `critica`) |
| `--umbral=SEVERIDAD` | Devuelve el código 1 si hay hallazgos de esta severidad o mayor (por defecto: `alta`) |
| `--generar-baseline` | Acepta los hallazgos actuales y deja de mostrarlos |
| `--sin-baseline` | Muestra también los hallazgos aceptados |
| `--baseline=FICHERO` | Ruta alternativa de la baseline |
| `--reglas=ID,ID` / `--omitir-reglas=ID,ID` | Ejecuta u omite reglas concretas |
| `--excluir=dir,dir` | Directorios adicionales que excluir |
| `--incluir-tests` | Analiza también `tests/` |
| `--sin-red` | No consulta las vulnerabilidades de dependencias |
| `--sin-color` | Salida sin colores |

Códigos de salida: `0` sin hallazgos ≥ umbral · `1` hay hallazgos ≥ umbral · `2` error.

## Severidad y certeza

La **severidad** expresa el impacto potencial (baja, media, alta o crítica). La **certeza** expresa
hasta qué punto la evidencia disponible permite sostener el hallazgo. Son dimensiones distintas:
una alerta crítica puede seguir necesitando validación.

| Certeza | Significado |
|---|---|
| `confirmada` | Validada mediante evidencia adicional, por ejemplo una prueba controlada o revisión manual reproducible. |
| `probable` | El flujo y el contexto apuntan a una vulnerabilidad, pero falta comprobar alguna condición de ejecución. |
| `potencial` | Patrón o flujo sospechoso detectado estáticamente; requiere revisión del contexto y de la alcanzabilidad. |
| `endurecimiento` | Recomendación preventiva que no afirma que exista una vulnerabilidad explotable. |

Por seguridad, los hallazgos del análisis estático se clasifican como `potencial` por defecto. El
escáner no marca una vulnerabilidad como confirmada solo por encontrar una expresión o una ruta
sospechosa. La certeza se incluye por hallazgo en el JSON (`certeza`) y se resume en
`resumen_certeza`; la salida de consola muestra severidad y certeza por separado.


## Severidad y certeza

La **severidad** expresa el impacto potencial (baja, media, alta o crítica). La **certeza** expresa
hasta qué punto la evidencia disponible permite sostener el hallazgo. Son dimensiones distintas:
una alerta crítica puede seguir necesitando validación.

| Certeza | Significado |
|---|---|
| `confirmada` | Validada mediante evidencia adicional, por ejemplo una prueba controlada o revisión manual reproducible. |
| `probable` | El flujo y el contexto apuntan a una vulnerabilidad, pero falta comprobar alguna condición de ejecución. |
| `potencial` | Patrón o flujo sospechoso detectado estáticamente; requiere revisión del contexto y de la alcanzabilidad. |
| `endurecimiento` | Recomendación preventiva que no afirma que exista una vulnerabilidad explotable. |

Por seguridad, los hallazgos del análisis estático se clasifican como `potencial` por defecto. El
escáner no marca una vulnerabilidad como confirmada solo por encontrar una expresión o una ruta
sospechosa. La certeza se incluye por hallazgo en el JSON (`certeza`) y se resume en
`resumen_certeza`; la salida de consola muestra severidad y certeza por separado.


## Falsos positivos: baseline

Para no tocar el proyecto analizado (ni comentarios en el código ni ficheros en su repositorio), los
hallazgos aceptados se guardan **fuera del proyecto**, en
`~/.config/scaner-php/baselines/<proyecto>-<hash>.json`:

```bash
scaner analizar /var/www/mi-proyecto --generar-baseline   # acepta lo actual
scaner analizar /var/www/mi-proyecto                      # a partir de ahora, solo lo nuevo
```

La huella de cada hallazgo no depende del número de línea, así que mover código no lo hace reaparecer.
Si cambia la línea afectada, sí vuelve a mostrarse.

## Reglas

| ID | Qué detecta |
|---|---|
| `SQL_INYECCION` | `DB::raw/select/statement`, métodos `*Raw`, SQL contaminado en `query/prepare/exec`, SQL construido en `execute`, condiciones CakePHP con claves dinámicas y columnas de `orderBy` controladas por el usuario |
| `COMANDO_INYECCION` | `exec`, `system`, `shell_exec`, `proc_open`, comillas invertidas y `Process::fromShellCommandline`; distingue comandos en cadena de argv sin shell y alerta si el ejecutable de argv está controlado por el usuario |
| `CODIGO_EJECUCION` | `eval`, `assert` con cadena, `preg_replace /e`, `call_user_func` y llamadas/`new` con nombre controlado por el usuario |
| `DESERIALIZACION_INSEGURA` | `unserialize()` sin `allowed_classes` |
| `INCLUSION_FICHEROS` | `include/require`, `render()`, `view()`, `ViewBuilder::setTemplate/setLayout` con ruta del usuario; `basename()` no se considera una allowlist ni evita por sí solo LFI |
| `RUTA_TRAVERSAL` | Funciones de ficheros, `Storage`, `download()`, `storeAs()`, `moveTo()` con rutas o nombres del usuario |
| `SSRF` | `Http::get()`, `Http::withOptions(['base_uri' => ...])`, clientes Guzzle/CakePHP/Symfony reconocidos por clase, tipo local o propiedad tipada, y `curl_init/curl_setopt/curl_setopt_array` con URL del usuario |
| `REDIRECCION_ABIERTA` | `redirect()`, `Redirect::to/away`, `$this->redirect()` y `header('Location')` con URL del usuario |
| `XSS_SALIDA` | `echo/print` de datos del usuario; `h()`, `e()` y `csrf_token()`; `htmlspecialchars/htmlentities` solo con `ENT_QUOTES`; no considera `strip_tags`, `json_encode` ni codificadores URL como escape HTML; en CakePHP, salida de plantilla sin `h()` |
| `XSS_BLADE` | `{!! !!}` en Blade |
| `ASIGNACION_MASIVA` | `$guarded = []`, `unguard()`, `forceFill`, `create/fill/update` con petición completa; en modelos Eloquent resueltos inspecciona `$fillable` y `$guarded` literales, marca atributos sensibles permitidos y respeta el `guarded=['*']` por defecto. También revisa `$_accessible['*' => true]` y `patchEntity` sin lista literal de `fields` en CakePHP |
| `SECRETO_EN_CODIGO` | Contraseñas, tokens, claves de API y salts escritos en el código |
| `CRIPTOGRAFIA_DEBIL` | `md5/sha1` en contraseñas, `rand/uniqid` para tokens, cifrados ECB/DES/RC4, `mcrypt` |
| `DEPURACION_OLVIDADA` | `dd`, `dump`, `var_dump`, `print_r`, `debug`, `phpinfo` |
| `CONFIG_LARAVEL` | `APP_DEBUG`, `APP_KEY`, `.env` en git, exclusiones de CSRF, CORS, cookies de sesión, paquetes de depuración en producción |
| `CONFIG_CAKEPHP` | `debug`, `Security.salt`, middleware CSRF/cabeceras/HTTPS, `app_local.php` y `.env` en git, `debug_kit` en producción |
| `EXPOSICION_PUBLICA` | `.env`, `.git`, volcados SQL, copias de seguridad, logs y claves dentro de `public/` o `webroot/` |
| `DEPENDENCIA_VULNERABLE` | Paquetes de `composer.lock` con avisos de seguridad publicados (los de `require-dev` bajan un nivel) |

## Limitaciones

- El análisis interprocedimental actual usa resúmenes sintácticos de retornos. Sigue dependencias de
  parámetros a través de variables locales, llamadas a métodos de la misma clase, llamadas estáticas
  resolubles y llamadas de instancia cuyo nombre de método es único en el proyecto. También resuelve
  servicios declarados mediante propiedades tipadas o promoción de propiedades en el constructor.
- La resolución de clases utiliza nombres cualificados y respeta namespaces e imports de PHP, incluidos
  los aliases en llamadas estáticas y en tipos de propiedades/promoción del constructor. También
  sigue herencia simple, métodos de traits y contratos con una implementación local inequívoca (o
  implementaciones con el mismo resumen). Resuelve bindings estáticos inequívocos de Laravel
  (`bind`, `singleton`, `scoped`) y CakePHP (`add`, `addShared`), pero no ejecuta factories,
  closures ni autowiring, ni resuelve aliases dinámicos o despacho dinámico.
- El flujo de control combina estados en `if/elseif/else`, `switch` y bucles
  (`while`, `do-while`, `for`, `foreach`). En bucles aplica el cuerpo repetidamente hasta estabilizar el estado abstracto, con un máximo de 32 pasadas; si no converge, ensancha el estado a contaminado para priorizar falsos positivos frente a falsos negativos. Si detecta un `break` o `continue` cuyo nivel alcanza el bucle actual, también ensancha conservadoramente el estado al salir: evita que una asignación posterior inalcanzable oculte taint. Distingue los niveles consumidos por `switch` y bucles anidados, y no cuenta transferencias dentro de closures o clases anidadas. `return`, excepciones y todas las rutas de salida todavía no se modelan como un grafo de flujo de control completo.
- Se combinan los efectos de asignaciones en ramas ternarias (también abreviadas), expresiones `match`, coalescencia `??` y operadores lógicos de cortocircuito (`&&`, `||`, `and`, `or`), incluidas las expresiones anidadas. El estado taint
  de propiedades `$this->propiedad` se conserva entre métodos de la misma clase durante el recorrido
  del fichero, incluidas escrituras en offsets de arrays. Para objetos locales creados con `new`, se
  conserva una identidad abstracta por variable y se propaga en alias directos (`$b = $a`); así se
  separan las propiedades de dos instancias distintas y se reconocen escrituras a través de un alias.
  La identidad se descarta al reasignar la variable con una expresión no resoluble y solo se conserva
  al unir ramas si todos los caminos mantienen la misma identidad. Los parámetros de objetos, los
  retornos de métodos, las factories, los alias complejos y la identidad entre llamadas no se resuelven:
  sus propiedades quedan como desconocidas. El estado de `$this` sigue compartiéndose conservadoramente
  entre instancias de una misma clase y puede generar falsos positivos. Se preindexan escrituras directas
  a `$this` desde fuentes conocidas para evitar depender del orden de declaración; las dependencias
  locales indirectas y los efectos a través de llamadas dinámicas siguen limitados. Las propiedades
  dinámicas y referencias complejas tampoco están cubiertas completamente.
- Los resúmenes son conservadores: pueden producir falsos positivos cuando una variable se reasigna o
  cuando existen ramas de ejecución distintas.
- El análisis de dependencias exige un `composer.lock` legible y con estructura válida; si está corrupto o contiene entradas mal formadas, se emite un aviso y no se presenta el análisis como completo. La consulta a Packagist solo acepta respuestas HTTP 200 y limita las redirecciones a HTTPS.

- En Laravel, el índice de clases recoge `$fillable` y `$guarded` literales, incluida la herencia y traits inequívocos. Para llamadas estáticas, variables locales y parámetros con tipo inequívoco, y propiedades `$this->modelo` tipadas, comprueba si la allowlist incluye nombres sensibles habituales (`is_admin`, `role`, `owner_id`, `balance`, etc.). Una lista literal sin esos nombres baja el hallazgo a BAJA; una lista dinámica queda en MEDIA. Si un modelo Eloquent no declara protección, se respeta el `guarded=['*']` predeterminado. `forceFill` sigue siendo de ALTA porque omite esa protección. No se resuelven todavía tipos de variables locales/parametrizadas ni configuración de fillable realizada dinámicamente en runtime.
- La regla SSRF resuelve clientes creados mediante `new`, variables locales con tipo inequívoco y propiedades `$this->cliente` tipadas, además de fachadas/factories reconocidas. No infiere tipos por nombres genéricos (`$client`, `$http`) ni resuelve alias, factories arbitrarias o dependencias inyectadas sin tipo.
- En ejecución de procesos, los comandos en forma de array (`proc_open`/`Process::run`) no se tratan como inyección de shell porque no pasan por ella. Sí se alerta si el primer elemento —el ejecutable— procede de la entrada del usuario. La contaminación de argumentos puede requerir controles de autorización adicionales aunque no permita inyectar metacaracteres de shell.

- El explorador no sigue enlaces simbólicos, limita el recorrido a 20.000 ficheros, 32 niveles y 2 MiB por fichero PHP. Los enlaces omitidos, ficheros grandes y análisis truncados se notifican en el informe; no se presenta un análisis parcial como completo.
- La revisión de exposición pública también limita su recorrido a 50.000 entradas y 32 niveles, y genera un hallazgo explícito si no puede revisar todo el directorio.
- No hace análisis dinámico. Es una ayuda para la revisión y no sustituye una auditoría manual ni un pentest.

## Desarrollo

```bash
php tests/ejecutar.php
```

La baseline se valida al cargarla (JSON, estructura y huellas SHA-1) y se escribe mediante
un fichero temporal y renombrado atómico para evitar dejarla truncada si el proceso falla.
Los errores de lectura/escritura se notifican como errores de ejecución. La CLI también rechaza
rutas posicionales múltiples y la combinación incompatible `--generar-baseline --sin-baseline`.

Los proyectos de `tests/fixtures` contienen vulnerabilidades a propósito. En sus ficheros PHP, una
línea con el comentario `// seguro` no debe generar hallazgos, y cualquier otra línea con un
comentario `// ...` debe generar al menos uno.

Flujo de ramas: `main` (estable) ← `develop` ← `feat/*` y `fix/*`.


## Licencia

MIT. Consulta el fichero [LICENSE](LICENSE).
