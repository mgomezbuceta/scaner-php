# scaner-php

Analizador estático de seguridad para proyectos **PHP**, independiente del framework.

Incluye reglas genéricas aplicables a PHP y reglas especializadas que se activan cuando se detectan
tecnologías o frameworks compatibles. Laravel y CakePHP cuentan con comprobaciones específicas
(Laravel 11–13 y CakePHP 4–5); los proyectos PHP puros, heredados o basados en otros frameworks
siguen recibiendo el análisis genérico y las comprobaciones tecnológicas que correspondan, sin
necesitar instalar ni declarar un framework concreto.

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
- Acceso a Internet solo si se habilita expresamente la comprobación remota de dependencias con `--con-red` (por defecto, el análisis no realiza conexiones externas).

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
scaner --version                                            # versión instalada
```

El informe de consola agrupa los hallazgos por severidad (de CRÍTICA a BAJA) y, dentro de cada una,
por regla. Para cada hallazgo muestra el identificador estable, el fichero y la línea, qué ocurre, su severidad,
certeza, estado de seguimiento y la recomendación de corrección. Por defecto no reproduce líneas de
código ni nombres ni rutas absolutas del proyecto.

### Opciones

| Opción | Descripción |
|---|---|
| `--formato=consola\|json` | Formato del informe (por defecto: `consola`) |
| `--salida=FICHERO` | Guarda el informe en un fichero |
| `--minima=SEVERIDAD` | Oculta los hallazgos por debajo de esta severidad (`baja`, `media`, `alta`, `critica`) |
| `--umbral=SEVERIDAD` | Devuelve el código 1 si hay hallazgos de esta severidad o mayor (por defecto: `alta`) |
| `--generar-baseline` | Silencia los hallazgos actuales en los informes, sin aceptarlos en el seguimiento |
| `--sin-baseline` | Muestra también los hallazgos silenciados por la baseline |
| `--baseline=FICHERO` | Ruta alternativa de la baseline |
| `--reglas=ID,ID` / `--omitir-reglas=ID,ID` | Ejecuta u omite reglas concretas |
| `--excluir=dir,dir` | Directorios adicionales que excluir |
| `--incluir-tests` | Analiza también `tests/` |
| `--incluir-reglas-especificas` | Activa heurísticas heredadas de una aplicación de referencia (CakePHP/Laravel); desactivadas por defecto |
| `--con-red` | Consulta Packagist para comprobar dependencias; envía los nombres de paquetes de `composer.lock` (opt-in) |
| `--sin-red` | Desactiva la consulta de red (comportamiento por defecto) |
| `--sin-color` | Salida sin colores |

Códigos de salida: `0` sin hallazgos ≥ umbral · `1` hay hallazgos ≥ umbral · `2` error.

## Severidad, certeza y tipo de hallazgo

Son tres dimensiones independientes:

- **Severidad**: impacto potencial (baja, media, alta o crítica).
- **Certeza**: solidez de la evidencia disponible.
- **Tipo**: naturaleza de la alerta.

| Certeza | Significado |
|---|---|
| `confirmada` | Validada mediante evidencia adicional, por ejemplo una prueba controlada o revisión manual reproducible. |
| `probable` | El flujo y el contexto apuntan a una vulnerabilidad, pero falta comprobar alguna condición de ejecución. |
| `potencial` | Patrón o flujo sospechoso detectado estáticamente; requiere revisar el contexto y la alcanzabilidad. |

| Tipo | Significado |
|---|---|
| `vulnerabilidad` | Hallazgo que apunta a un fallo de seguridad explotable. |
| `riesgo_configuracion` | Configuración que puede debilitar la seguridad, sin demostrar por sí sola una explotación. |
| `recomendacion` | Medida preventiva o de endurecimiento. |

Por seguridad, los hallazgos del análisis estático se clasifican como `potencial` por defecto. El
escáner no marca una vulnerabilidad como confirmada solo por encontrar una expresión o una ruta
sospechosa. La certeza (`certeza`) y el tipo (`tipo`) se incluyen en cada hallazgo JSON; el resumen
`resumen_certeza` agrupa por certeza y `resumen_tipo` por categoría. La consola muestra severidad, certeza y tipo por separado.

En las reglas actuales, los flujos directos de entrada no confiable a sinks SQL/XSS, las
versiones de dependencias afectadas por avisos publicados, los bypasses LDAP sin validación de
contraseña, la asignación de roles privilegiados y la sobrescritura del propietario después de
comprobar la sesión se marcan como `probable`. Los avisos aislados de `$guarded = []` o
`$_accessible['*' => true]`, sin un flujo de datos no confiables demostrado, se clasifican como
`riesgo_configuracion` con certeza `potencial`. La ausencia de limitación de intentos en login se
presenta como `recomendacion`; las heurísticas de autorización/propiedad que no demuestran un flujo
directo se mantienen como `potencial` hasta contrastarlas con el contexto de ejecución y las políticas
reales.

## Falsos positivos: baseline

Para no tocar el proyecto analizado (ni comentarios en el código ni ficheros en su repositorio), la
baseline guarda fuera del proyecto las huellas de los hallazgos que se quieren silenciar, en
`~/.config/scaner-php/baselines/<proyecto>-<hash>.json`:

```bash
scaner analizar /var/www/mi-proyecto --generar-baseline   # silencia lo actual en los informes
scaner analizar /var/www/mi-proyecto                      # a partir de ahora, solo lo nuevo
```

La huella de cada hallazgo no depende del número de línea, así que mover código no lo hace reaparecer.
Si cambia el fragmento afectado, puede volver a mostrarse. La baseline solo silencia los hallazgos: no cambia su estado en el seguimiento persistente. Para aceptar formalmente un riesgo, cambia su estado a `aceptado` con `scaner seguimiento`.

## Seguimiento persistente de hallazgos

Cada auditoría registra los hallazgos fuera del proyecto, en
`$XDG_STATE_HOME/scaner-php/seguimiento/<id-proyecto>.json` (por defecto,
`~/.local/state/scaner-php/seguimiento/`). El directorio se crea con permisos `0700` y los
ficheros de datos/bloqueo con `0600`. El registro conserva un ID estable, el estado, el responsable,
las fechas, el historial de cambios, el impacto potencial y cómo validar la corrección.

Estados disponibles:

| Estado | Significado |
|---|---|
| `abierto` | Detectado y pendiente de tratamiento |
| `en_curso` | En proceso de corrección |
| `corregido` | Ausente en una auditoría completa del mismo alcance |
| `aceptado` | Riesgo aceptado explícitamente |
| `reabierto` | Había sido corregido y vuelve a detectarse |

Comandos:

```bash
scaner analizar /var/www/mi-proyecto
scaner seguimiento /var/www/mi-proyecto
scaner seguimiento /var/www/mi-proyecto --id=ID  # muestra el historial
scaner seguimiento /var/www/mi-proyecto --id=ID --estado=en_curso --responsable="Equipo backend" --nota="En revisión"
scaner seguimiento /var/www/mi-proyecto --id=ID --estado=corregido --nota="Validado en producción"
```

Los estados manuales y sus notas quedan registrados en el historial. Un hallazgo marcado como
corregido que vuelve a aparecer pasa a `reabierto`; un riesgo aceptado permanece aceptado hasta
que se cambie expresamente su estado.

La ausencia de un hallazgo solo permite marcarlo como corregido cuando se ejecuta una auditoría
completa con el mismo alcance que la última auditoría completa. Los análisis con reglas filtradas,
exclusiones, comprobación de dependencias desactivada, errores de análisis o recorrido truncado no
cierran hallazgos. Para que el análisis pueda considerarse completo debe habilitarse `--con-red`; el envío de nombres de paquetes es explícito. El filtro `--minima` y la baseline no impiden que el registro recoja los hallazgos.

## Privacidad de informes

- Los informes no incluyen fragmentos literales del código fuente ni rutas absolutas del proyecto.
- Se sanea el texto exportado para retirar controles de terminal y patrones habituales de credenciales, incluidas URLs MySQL/PostgreSQL con usuario y contraseña.
- La alerta de `.env` distribuido exige que Git tenga el fichero en su índice; un `.env` local ignorado no se considera publicado.
- Los informes guardados con `--salida` se publican de forma atómica y con permisos `0600`.
- El JSON sustituye secuencias UTF-8 inválidas para evitar que un hallazgo impida generar el informe.

El saneamiento es una defensa adicional, no una garantía de que cualquier secreto imaginable pueda
reconocerse. Por eso se evita exportar el código fuente y se recomienda proteger también el directorio
donde se guarden los informes.

La consulta de vulnerabilidades de dependencias está desactivada por defecto. Solo con `--con-red` se
contacta con Packagist, enviando los nombres de paquetes de `composer.lock` (nunca el código fuente ni
las credenciales). Si no quieres revelar siquiera esos metadatos, no actives esa opción.

## Reglas

Las reglas `CONTROL_ACCESO_CAKE` y `CONTROL_ACCESO_LARAVEL` conservan comprobaciones de una aplicación de referencia con rutas y entidades concretas. Se excluyen del análisis genérico por defecto para evitar falsos positivos y dependencia de esa estructura. Actívalas expresamente con `--incluir-reglas-especificas` o seleccionándolas con `--reglas=ID`.


| ID | Qué detecta |
|---|---|
| `SQL_INYECCION` | `DB::raw/select/statement`, métodos `*Raw`, SQL contaminado en `query/prepare/exec`, `executeQuery/executeStatement` de Doctrine DBAL, SQL construido en `execute`, condiciones CakePHP con claves dinámicas y columnas de `orderBy` controladas por el usuario; reconoce argumentos nombrados en los sinks cubiertos |
| `COMANDO_INYECCION` | `exec`, `system`, `shell_exec`, `proc_open`, comillas invertidas y `Process::fromShellCommandline`; distingue comandos en cadena de argv sin shell y alerta si el ejecutable de argv está controlado por el usuario |
| `CODIGO_EJECUCION` | `eval`, `preg_replace /e`, llamadas dinámicas y callbacks nativos (`array_map`, `array_reduce`, `preg_replace_callback`, handlers y autoloaders) controlados por el usuario; no trata `assert()` como `eval` en PHP 8 |
| `DESERIALIZACION_INSEGURA` | `unserialize()` con datos no confiables sin `allowed_classes => false`; admite argumentos nombrados |
| `XXE` | `simplexml_load_string()`, `simplexml_load_file()`, `DOMDocument::load()/loadXML()` y `XMLReader::open()/XML()` cuando reciben XML no confiable con `LIBXML_NOENT`, `LIBXML_DTDLOAD`, `LIBXML_DTDATTR` o `LIBXML_DTDVALID`; `LIBXML_NONET` no evita por sí solo la lectura de ficheros locales |
| `INCLUSION_FICHEROS` | `include/require`, `render()`, `view()`, `ViewBuilder::setTemplate/setLayout` con ruta del usuario; `basename()` no se considera una allowlist ni evita por sí solo LFI |
| `RUTA_TRAVERSAL` | Funciones de ficheros (`file_put_contents`, `copy`, `rename`, `move_uploaded_file`, etc.), `Storage`, `download()`, `storeAs()`, `moveTo()` con rutas o nombres del usuario; reconoce argumentos nombrados. Distingue rutas acotadas por directorio fijo y `ltrim(basename(...), '.')` (no confía en `basename()` aislado, porque conserva `..`), validadores locales/PSR-4 solo cuando comprueba rechazo de traversal y contención canónica (`realpath`), y nombres de fichero filtrados a una allowlist sin separadores; no infiere seguridad por el nombre del helper |
| `SSRF` | Wrappers PHP (`file_get_contents`, `fopen`, `readfile`, etc.) con destino dinámico, `Http::get()`, `Http::withOptions(['base_uri' => ...])`, clientes Guzzle/CakePHP/Symfony reconocidos por clase/tipo y cURL; los destinos dinámicos sin esquema confirmado se notifican como potenciales |
| `REDIRECCION_ABIERTA` | `redirect()`, `Redirect::to/away`, `$this->redirect()` y `header('Location')` con URL del usuario |
| `XSS_SALIDA` | `echo/print` de datos del usuario; `h()` solo en CakePHP y `e()` solo en Laravel; `htmlspecialchars/htmlentities` con `ENT_QUOTES` explícito o sus flags predeterminados de PHP 8.3; no considera `strip_tags`, `json_encode` ni codificadores URL como escape HTML; en CakePHP, propiedades de entidades sin escape se notifican como riesgo potencial de XSS almacenado |
| `XSS_BLADE` | `{!! !!}` en Blade |
| `ASIGNACION_MASIVA` | `$guarded = []`, `unguard()`, `forceFill`, `create/fill/update` con petición completa; en modelos Eloquent resueltos inspecciona `$fillable` y `$guarded` literales. En CakePHP revisa `$_accessible`, `fields`, `associated` y `patchEntity/newEntity`; una allowlist de la entidad principal no se considera suficiente cuando se marshallan asociaciones |
| `SECRETO_EN_CODIGO` | Contraseñas, tokens, claves de API y salts escritos en el código |
| `CRIPTOGRAFIA_DEBIL` | `md5/sha1` en contraseñas, `rand/uniqid/mt_rand` para tokens y PIN, cifrados ECB/DES/RC4, `mcrypt` |
| `DEPURACION_OLVIDADA` | `dd`, `dump`, `var_dump`, `print_r`, `var_export`, `debug`, `phpinfo`; reconoce cuándo `print_r/var_export` devuelven una cadena |
| `SEGURIDAD_IDENTIDAD` | Filtros LDAP dinámicos sin escape verificable, transporte LDAP sin TLS, bypass de autenticación CakePHP, regeneración de sesión y secretos `.env` versionados |
| `CONTROL_ACCESO_LARAVEL` | Rutas y acciones sensibles, comprobaciones de propiedad/IDOR y autorización por Policy/Gate o middleware `can` |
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

- La detección de framework no limita el análisis general: las reglas de código y las reglas de proyecto independientes (por ejemplo, exposición pública, secretos versionados y LDAP) se ejecutan también cuando no se reconoce Laravel o CakePHP. Las comprobaciones ligadas a una plataforma concreta deben activarse solo si esa plataforma está presente; la ausencia de LDAP, por ejemplo, no genera hallazgos por sí misma.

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

Las contribuciones se integran en `main` mediante pull requests. Las ramas de trabajo pueden nombrarse según su propósito (`feat/*`, `fix/*`, `docs/*`, etc.); no se requiere una rama `develop`.


## Licencia

MIT. Consulta el fichero [LICENSE](LICENSE).
