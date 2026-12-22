# scaner-php

<p align="center">
  <strong>Analizador estático de seguridad para proyectos PHP</strong><br>
  Detecta riesgos en el código, la configuración, los ficheros públicos y las dependencias.
</p>

<p align="center">
  <a href="https://github.com/mgomezbuceta/scaner-php/actions/workflows/tests.yml"><img src="https://github.com/mgomezbuceta/scaner-php/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests"></a>
  <img src="https://img.shields.io/badge/PHP-%3E%3D%208.3-777BB4?logo=php&logoColor=white" alt="PHP 8.3+">
  <a href="https://github.com/mgomezbuceta/scaner-php/blob/main/LICENSE"><img src="https://img.shields.io/github/license/mgomezbuceta/scaner-php" alt="Licencia MIT"></a>
</p>

**scaner-php** es una herramienta de línea de comandos que realiza análisis estático de seguridad sobre aplicaciones PHP. Está diseñada para trabajar con proyectos de distintas arquitecturas: aplicaciones PHP sin framework, desarrollos propios y proyectos que utilizan frameworks conocidos.

No necesita que la aplicación analizada instale scaner-php ni que modifique su código. El análisis se ejecuta desde fuera del proyecto y genera un informe con los hallazgos y recomendaciones.

> [!IMPORTANT]
> scaner-php es una herramienta de apoyo a la revisión de seguridad. Un hallazgo requiere validar su contexto y un resultado sin hallazgos no demuestra que una aplicación sea segura. No sustituye una auditoría manual, pruebas dinámicas ni un pentest.

## Contenido

- [Características](#características)
- [Cómo funciona](#cómo-funciona)
- [Compatibilidad](#compatibilidad)
- [Requisitos](#requisitos)
- [Instalación](#instalación)
- [Uso rápido](#uso-rápido)
- [Comandos y opciones](#comandos-y-opciones)
- [Interpretar los resultados](#interpretar-los-resultados)
- [Baseline: gestionar ruido conocido](#baseline-gestionar-ruido-conocido)
- [Seguimiento de hallazgos](#seguimiento-de-hallazgos)
- [Reglas de seguridad](#reglas-de-seguridad)
- [Privacidad y conexiones de red](#privacidad-y-conexiones-de-red)
- [Limitaciones conocidas](#limitaciones-conocidas)
- [Desarrollo y pruebas](#desarrollo-y-pruebas)
- [Contribuir](#contribuir)
- [Licencia](#licencia)

## Características

- **Análisis de código PHP mediante AST**, utilizando [nikic/php-parser](https://github.com/nikic/PHP-Parser), en lugar de depender únicamente de búsquedas de texto.
- **Seguimiento conservador de datos no confiables** desde entradas habituales hasta operaciones sensibles (*sources* y *sinks*).
- **Análisis entre métodos** mediante resúmenes parámetro-retorno y resolución local de clases y servicios cuando la información disponible es inequívoca.
- **Reglas genéricas** para vulnerabilidades frecuentes, aplicables sin depender de Laravel o CakePHP.
- **Comprobaciones específicas de framework** cuando se reconoce una tecnología compatible.
- **Revisión del proyecto**: configuración, exposición de ficheros en directorios públicos y dependencias con avisos de seguridad conocidos.
- **Análisis de un repositorio por su URL**, descargado en un directorio temporal que se borra al terminar.
- **Informe HTML para decidir y corregir**, con resumen, orden de corrección y guía por problema.
- **Informes en consola o JSON**, con severidad, certeza, tipo, ubicación y recomendación.
- **Baseline externa** para silenciar hallazgos conocidos sin modificar el proyecto auditado.
- **Seguimiento persistente** del ciclo de vida de cada hallazgo.
- **Ejecución sin red por defecto**. La consulta remota de dependencias requiere activación expresa.
- **Diseñada para no alterar el proyecto analizado**: no inserta comentarios, anotaciones ni ficheros de configuración en él.

## Cómo funciona

El proceso general puede resumirse así:

```mermaid
flowchart TD
    A["Proyecto PHP"] --> B["Detección de estructura y tecnologías"]
    B --> C["Exploración de ficheros"]
    C --> D["Análisis AST y flujo de datos"]
    B --> E["Revisión de configuración y exposición pública"]
    B --> F["Revisión de dependencias (optativa)"]
    D --> G["Consolidación de hallazgos"]
    E --> G
    F --> G
    G --> H["Baseline y seguimiento"]
    H --> I["Informe consola / JSON"]
```

1. **Identifica el proyecto** y detecta las tecnologías reconocibles.
2. **Recorre los ficheros** dentro de los límites configurados, respetando exclusiones y evitando seguir enlaces simbólicos.
3. **Analiza el código PHP** mediante su árbol sintáctico. Reconoce fuentes de entrada, operaciones sensibles y determinadas transformaciones o validaciones.
4. **Revisa el proyecto** y, si se solicita, consulta avisos de seguridad de las dependencias.
5. **Consolida los resultados**, actualiza el seguimiento y aplica la baseline y los filtros de presentación.
6. **Genera el informe** y devuelve un código de salida útil para automatizaciones.

El análisis interprocedimental es deliberadamente conservador: solo sigue relaciones que puede resolver con suficiente evidencia local. No ejecuta la aplicación ni intenta reproducir una explotación.

## Compatibilidad

### PHP y frameworks

| Entorno | Cobertura |
|---|---|
| PHP sin framework | Reglas genéricas de código y comprobaciones de proyecto aplicables. |
| Framework propio o no reconocido | Reglas genéricas y comprobaciones tecnológicas reconocibles; no necesita declarar un framework. |
| Laravel 11–13 | Reglas genéricas y comprobaciones específicas de Laravel. |
| CakePHP 4–5 | Reglas genéricas y comprobaciones específicas de CakePHP. |
| Otras versiones | Se intenta realizar el análisis genérico cuando sea posible; las versiones fuera del rango probado se notifican. |

La detección de framework no condiciona la ejecución de las reglas genéricas. Por ejemplo, la ausencia de LDAP no genera por sí misma un hallazgo ni impide analizar el resto del proyecto.

Las reglas `CONTROL_ACCESO_CAKE` y `CONTROL_ACCESO_LARAVEL` conservan heurísticas vinculadas a rutas y entidades de una aplicación de referencia. Por ese motivo están desactivadas en el análisis genérico. Se pueden activar expresamente con `--incluir-reglas-especificas` o seleccionándolas mediante `--reglas`.

### Plataformas de ejecución

- PHP **8.3 o superior** para ejecutar scaner-php.
- Composer 2 para instalar las dependencias.
- Linux y otros entornos donde estén disponibles PHP CLI y Composer. El flujo de CI del proyecto valida PHP 8.3, 8.4 y 8.5.

## Requisitos

- PHP CLI 8.3 o superior.
- Composer.
- Acceso a Internet únicamente si se utiliza `--con-red` para consultar avisos de dependencias.

Comprueba las versiones instaladas:

```bash
php -v
composer --version
```

## Instalación

Clona el repositorio e instala las dependencias:

```bash
git clone https://github.com/mgomezbuceta/scaner-php.git
cd scaner-php
composer install
```

Prueba la instalación:

```bash
php bin/scaner --version
php bin/scaner --help
php bin/scaner reglas
```

### Uso desde cualquier directorio

Puedes crear un enlace simbólico en un directorio incluido en tu `PATH`:

```bash
mkdir -p "$HOME/.local/bin"
ln -s "$PWD/bin/scaner" "$HOME/.local/bin/scaner"
```

Asegúrate de que `$HOME/.local/bin` está incluido en tu `PATH`. Si ya existe un enlace o ejecutable con ese nombre, comprueba su destino antes de sustituirlo.

También puedes ejecutar siempre la herramienta indicando su ruta completa:

```bash
/ruta/a/scaner-php/bin/scaner analizar /ruta/al/proyecto
```

### Instalación sin dependencias de desarrollo

Para una instalación destinada únicamente a ejecutar el analizador:

```bash
composer install --no-dev --no-interaction --prefer-dist
```

## Uso rápido

Analizar un repositorio sin tener una copia (usa tu acceso de Git; admite HTTPS y SSH):

```bash
scaner analizar https://github.com/usuario/proyecto.git --salida=informe.html
scaner analizar git@github.com:usuario/privado.git --rama=develop --salida=informe.html
```

Analizar un proyecto guardado en el equipo:

```bash
scaner analizar /var/www/mi-proyecto
```

Mostrar únicamente hallazgos de severidad alta o crítica:

```bash
scaner analizar /var/www/mi-proyecto --minima=alta
```

Generar un informe JSON:

```bash
scaner analizar /var/www/mi-proyecto --formato=json --salida=informe.json
```

Listar las reglas disponibles:

```bash
scaner reglas
```

Consultar la ayuda completa:

```bash
scaner --help
```

## Comandos y opciones

### Comandos

| Comando | Función |
|---|---|
| `analizar <url>` | Descarga la última revisión del repositorio en un directorio temporal, la analiza y la borra. |
| `analizar <ruta>` | Analiza el proyecto indicado. Si no se indica ruta, utiliza el directorio actual. |
| `reglas` | Muestra las reglas disponibles y señala las específicas opcionales. |
| `seguimiento <ruta>` | Lista los hallazgos registrados para el proyecto. |
| `seguimiento <ruta> --id=ID` | Muestra el historial de un hallazgo. |
| `seguimiento <ruta> --id=ID --estado=ESTADO` | Cambia el estado de un hallazgo. |
| `--help` | Muestra la ayuda. |
| `--version` | Muestra la versión instalada. |

### Opciones de análisis

| Opción | Descripción |
|---|---|
| `--formato=consola` | Genera el informe legible por terminal (valor predeterminado). |
| `--formato=json` | Genera el informe en JSON. |
| `--formato=html` | Genera el informe para decidir y corregir. Es un único fichero, sin scripts, que se puede imprimir en PDF. |
| `--salida=FICHERO` | Guarda el informe con permisos `0600`. Las extensiones `.html` y `.json` fijan el formato. No puede estar dentro del proyecto analizado. |
| `--rama=RAMA` | Rama que se descarga al analizar una URL. |
| `--leer-env` | Autoriza a leer `.env` (Laravel) o `config/.env` (CakePHP; si no hay `.env`, `config/app_local.php`) sin preguntar. |
| `--minima=SEVERIDAD` | Oculta en el informe los hallazgos inferiores a `baja`, `media`, `alta` o `critica`. |
| `--umbral=SEVERIDAD` | Define el umbral que hace que el proceso devuelva código `1`. Por defecto, `alta`. |
| `--reglas=ID,ID` | Ejecuta únicamente las reglas indicadas. Un ID desconocido es un error (código `2`). |
| `--omitir-reglas=ID,ID` | Excluye las reglas indicadas. |
| `--excluir=dir,dir` | Excluye directorios adicionales, relativos al proyecto. |
| `--incluir-tests` | Incluye el directorio `tests/` en el análisis. |
| `--incluir-reglas-especificas` | Activa las heurísticas específicas de la aplicación de referencia CakePHP/Laravel. |
| `--sin-color` | Desactiva los colores de la salida de consola. |

### Opciones de baseline y red

| Opción | Descripción |
|---|---|
| `--generar-baseline` | Guarda los hallazgos actuales en la baseline para que no aparezcan en informes posteriores. |
| `--sin-baseline` | Muestra también los hallazgos silenciados por la baseline. |
| `--baseline=FICHERO` | Utiliza una ruta alternativa para la baseline. El fichero se crea con permisos `0600`; no se modifican los de un directorio existente. No puede estar dentro del proyecto analizado. |
| `--con-red` | Consulta Packagist sin preguntar para comprobar avisos de seguridad de las dependencias. |
| `--sin-red` | No consulta la red y no pregunta. |

> [!NOTE]
> `--minima` controla lo que se muestra; `--umbral` controla el código de salida. Son opciones independientes. La baseline tampoco elimina los hallazgos del seguimiento persistente.

## Interpretar los resultados

Cada hallazgo contiene varias dimensiones. No deben confundirse:

### Severidad

Indica el impacto potencial:

| Nivel | Interpretación |
|---|---|
| **CRÍTICA** | Riesgo de impacto muy elevado que requiere atención prioritaria. |
| **ALTA** | Riesgo importante que debe revisarse y corregirse con prioridad. |
| **MEDIA** | Riesgo relevante cuya explotación o impacto depende del contexto. |
| **BAJA** | Riesgo limitado o medida de endurecimiento de menor prioridad. |

### Certeza

Indica la solidez de la evidencia estática:

| Valor | Significado |
|---|---|
| `confirmada` | Validada mediante evidencia adicional, por ejemplo una prueba controlada o una revisión manual reproducible. |
| `probable` | El flujo y el contexto apuntan a una vulnerabilidad, pero falta comprobar alguna condición de ejecución. |
| `potencial` | Se ha detectado un patrón o flujo sospechoso; requiere revisar el contexto y la alcanzabilidad. |

El analizador no marca un hallazgo como confirmado únicamente por encontrar una expresión sospechosa. La mayoría de los resultados estáticos requieren validación en la aplicación real.

### Tipo

| Tipo | Significado |
|---|---|
| `vulnerabilidad` | Hallazgo que apunta a un fallo de seguridad explotable. |
| `riesgo_configuracion` | Configuración que puede debilitar la seguridad, sin demostrar por sí sola una explotación. |
| `recomendacion` | Medida preventiva o de endurecimiento. |

El informe muestra también la regla que ha generado el hallazgo, el fichero y la línea, un identificador estable y una recomendación de corrección. La salida evita reproducir fragmentos del código fuente y rutas absolutas del proyecto.

### Códigos de salida

| Código | Significado |
|---|---|
| `0` | No hay hallazgos que alcancen el umbral configurado, o la operación terminó correctamente. |
| `1` | Existe al menos un hallazgo que alcanza el umbral configurado. |
| `2` | Se ha producido un error que impide completar la operación. |

El código `0` no equivale a una certificación de seguridad. Comprueba también los avisos del informe y si el análisis se ha completado.

### Informe JSON

El formato JSON está pensado para integrarse con scripts, pipelines y herramientas externas. Incluye metadatos del análisis, resúmenes y el detalle de los hallazgos.

Entre sus campos principales están:

| Campo | Contenido |
|---|---|
| `herramienta`, `version`, `fecha` | Identificación de la herramienta y fecha de ejecución. |
| `proyecto` | Framework detectado y versión, si se conoce. |
| `ficheros_analizados`, `duracion_segundos` | Métricas de ejecución. |
| `resumen` | Recuento de hallazgos por severidad. |
| `resumen_certeza`, `resumen_tipo` | Recuentos por certeza y tipo. |
| `ocultos_por_baseline`, `ocultos_por_severidad` | Hallazgos no mostrados por esos filtros. |
| `avisos`, `auditoria_completa` | Incidencias del análisis e indicador de completitud. |
| `resumen_ejecutivo`, `seguimiento` | Recuento de hallazgos visibles y estados persistentes. |
| `hallazgos` | Lista de hallazgos con ID, regla, severidad, certeza, tipo, fichero, línea, descripción, impacto, validación y recomendación. |

Ejemplo de generación:

```bash
scaner analizar /var/www/mi-proyecto \
  --formato=json \
  --salida=/var/reports/scaner-php.json
```

El campo `auditoria_completa` debe comprobarse antes de utilizar un informe como evidencia de que se ha revisado todo el alcance. Un JSON válido puede representar un análisis parcial.

## Baseline: gestionar ruido conocido

La baseline permite ocultar hallazgos conocidos sin modificar el código del proyecto ni añadir anotaciones a sus ficheros.

Por defecto, las huellas se guardan fuera del proyecto, en:

```text
~/.config/scaner-php/baselines/
```

Genera una baseline después de revisar los resultados iniciales:

```bash
scaner analizar /var/www/mi-proyecto --generar-baseline
```

En los análisis siguientes se mostrarán los hallazgos nuevos o aquellos cuya huella haya cambiado:

```bash
scaner analizar /var/www/mi-proyecto
```

Para mostrar también los hallazgos silenciados:

```bash
scaner analizar /var/www/mi-proyecto --sin-baseline
```

La huella no depende del número de línea, por lo que mover código no hace reaparecer automáticamente un hallazgo. Si cambia el fragmento afectado, puede volver a mostrarse.

**Importante:** la baseline solo afecta a la presentación del informe. No acepta riesgos ni cambia el estado de los hallazgos en el seguimiento. Para aceptar formalmente un riesgo utiliza el estado `aceptado`.

## Seguimiento de hallazgos

El seguimiento mantiene un registro persistente por proyecto, independiente del repositorio analizado. Su ubicación predeterminada es:

```text
~/.local/state/scaner-php/seguimiento/
```

Si está definida la variable `XDG_STATE_HOME`, se utiliza esa ubicación como base.

El registro conserva el identificador, estado, responsable, fechas, notas e historial de cambios. Los directorios se crean con permisos `0700` y los ficheros de datos y bloqueo con permisos `0600`.

### Estados disponibles

| Estado | Significado |
|---|---|
| `abierto` | Hallazgo detectado y pendiente de tratamiento. |
| `en_curso` | Se está trabajando en su corrección. |
| `corregido` | Ha dejado de aparecer en una auditoría completa del mismo alcance. |
| `aceptado` | El riesgo se ha aceptado expresamente. |
| `reabierto` | Un hallazgo que se había corregido vuelve a detectarse. |

### Ejemplos

Listar los hallazgos registrados:

```bash
scaner seguimiento /var/www/mi-proyecto
```

Consultar el historial de un hallazgo:

```bash
scaner seguimiento /var/www/mi-proyecto --id=ID
```

Marcarlo como en curso:

```bash
scaner seguimiento /var/www/mi-proyecto \
  --id=ID \
  --estado=en_curso \
  --responsable="Equipo backend" \
  --nota="En revisión"
```

Marcarlo como corregido:

```bash
scaner seguimiento /var/www/mi-proyecto \
  --id=ID \
  --estado=corregido \
  --nota="Corrección validada"
```

Los cambios manuales quedan registrados en el historial. Si un hallazgo corregido vuelve a aparecer, pasa a `reabierto`. Un riesgo aceptado permanece en ese estado hasta que se cambie expresamente.

### Cuándo se considera completa una auditoría

La herramienta solo puede cerrar hallazgos por ausencia cuando la ejecución actual es una auditoría completa y tiene el mismo alcance que la última auditoría completa.

No se considera completa una ejecución con reglas filtradas, reglas omitidas, exclusiones adicionales, comprobación de dependencias desactivada, errores de análisis o recorrido incompleto. Para que el análisis pueda considerarse completo a efectos del seguimiento debe activarse `--con-red`; el envío de nombres de paquetes es explícito.

Esto evita que un análisis parcial marque por error como corregidos hallazgos que simplemente no se han revisado.

## Reglas de seguridad

La herramienta agrupa las comprobaciones en reglas de código y reglas de proyecto. La lista exacta de reglas disponible en la versión instalada se obtiene con:

```bash
scaner reglas
```

### Reglas de código

| Regla | Qué busca |
|---|---|
| `SQL_INYECCION` | Datos no confiables en consultas SQL, consultas dinámicas, métodos raw, PDO, Doctrine DBAL y operaciones de consulta reconocidas de CakePHP. |
| `COMANDO_INYECCION` | Datos no confiables en ejecución de comandos y procesos, distinguiendo comandos de shell de argumentos separados. |
| `CODIGO_EJECUCION` | Ejecución dinámica de código, callbacks y llamadas dinámicas controladas por datos no confiables. |
| `DESERIALIZACION_INSEGURA` | Uso de `unserialize()` con datos no confiables sin restricciones adecuadas de clases. |
| `XXE` | Procesamiento de XML con opciones que pueden habilitar entidades externas o carga de DTD. |
| `INCLUSION_FICHEROS` | Inclusión o renderizado de plantillas con rutas controladas por el usuario. |
| `RUTA_TRAVERSAL` | Acceso, escritura, movimiento o descarga de ficheros con rutas o nombres no confiables. |
| `SSRF` | Peticiones HTTP o acceso a recursos cuyo destino puede estar controlado por el usuario. |
| `REDIRECCION_ABIERTA` | Redirecciones hacia URLs externas controladas por el usuario. |
| `XSS_SALIDA` | Salida HTML de datos no confiables sin escape contextual adecuado. |
| `ASIGNACION_MASIVA` | Asignación masiva insegura en modelos Eloquent y entidades CakePHP. |
| `SECRETO_EN_CODIGO` | Contraseñas, tokens, claves de API y otros secretos escritos en el código. |
| `CRIPTOGRAFIA_DEBIL` | Algoritmos o generadores inadecuados para contraseñas, tokens y operaciones criptográficas. |
| `DEPURACION_OLVIDADA` | Funciones y llamadas de depuración que pueden exponer información o quedar en producción. |

### Reglas de proyecto y framework

| Regla | Qué busca |
|---|---|
| `XSS_BLADE` | Salida sin escape mediante sintaxis Blade `{!! !!}`. |
| `SEGURIDAD_IDENTIDAD` | Determinados riesgos de autenticación, sesión, LDAP y secretos de entorno versionados. |
| `CONTROL_ACCESO_LARAVEL` | Rutas y acciones sensibles, comprobaciones de propiedad/IDOR y autorización mediante Policy, Gate o middleware `can`. Es específica y opcional. |
| `CONFIG_LARAVEL` | Configuración de depuración, clave de aplicación, CSRF, CORS, cookies de sesión y paquetes de depuración. |
| `CONFIG_CAKEPHP` | Configuración de depuración, salt, CSRF, cabeceras, HTTPS, configuración local y herramientas de depuración. |
| `CONTROL_ACCESO_CAKE` | Comprobaciones de acceso y propiedad propias de la aplicación de referencia. Es específica y opcional. |
| `EXPOSICION_PUBLICA` | Ficheros sensibles, copias, volcados, logs, claves y directorios internos expuestos bajo `public/` o `webroot/`. |
| `DEPENDENCIA_VULNERABLE` | Dependencias de `composer.lock` (o, si falta, de `composer.json`) con avisos de seguridad publicados, y paquetes abandonados. |

La detección depende del contexto y de la información que el analizador pueda resolver. Por ejemplo:

- `basename()` por sí solo no se considera una protección suficiente frente a traversal.
- Los validadores locales de rutas solo se reconocen cuando se puede comprobar el rechazo de traversal y la contención canónica.
- En comandos, una lista de argumentos separada no se trata automáticamente como inyección de shell; se revisa también si el ejecutable está controlado por el usuario.
- Las reglas de asignación masiva tienen en cuenta las allowlists reconocibles, pero no pueden garantizar el comportamiento de configuración dinámica en tiempo de ejecución.

## Privacidad y conexiones de red

El escáner **nunca escribe en el proyecto analizado**: rechaza guardar en él informes, baseline o seguimiento.

El contenido de `.env` (en CakePHP, `config/.env`) solo se lee con tu permiso. Si un proyecto CakePHP no tiene `.env`, el permiso se pide para `config/app_local.php`; si lo tiene, `app_local.php` se analiza como el resto del código, sin otra pregunta. En una terminal se pregunta; en un script hay que indicar `--leer-env`. Si el fichero existe y no se puede leer por cualquier razón (sin autorización, sin permisos de lectura, enlace simbólico, tamaño excesivo), **el análisis se detiene** con código `2`, explica el motivo y no guarda nada: un informe sin esa configuración podría dar por seguro un proyecto que no lo es. En un repositorio descargado por URL no se pregunta: si contiene un `.env`, ya está publicado en él.

El análisis local no necesita conexión a Internet. En una terminal se pregunta antes de consultar las dependencias; en un script la consulta está desactivada salvo con `--con-red`.

Cuando se utiliza `--con-red`:

- Se consulta Packagist para contrastar las dependencias de `composer.lock` con avisos de seguridad publicados.
- Se envían solo los nombres de los paquetes. Los que `composer.lock` no atribuye a Packagist se omiten; sin `composer.lock` se envían todos los nombres de `composer.json`.
- No se envía el código fuente del proyecto ni sus credenciales.

Si no quieres revelar los nombres de los paquetes, no actives esta opción.

Otras medidas de protección:

- Los informes no incluyen fragmentos literales del código fuente ni rutas absolutas del proyecto.
- El texto exportado se sanea para retirar controles de terminal y patrones habituales de credenciales.
- La alerta sobre `.env` distribuido comprueba que Git tenga el fichero en su índice; un fichero local ignorado no se considera publicado.
- Git se invoca sin red e ignorando `core.fsmonitor` y los hooks del repositorio analizado, que podrían ejecutar programas ajenos.
- Los informes escritos con `--salida` se guardan de forma atómica y con permisos `0600`.
- El saneamiento de salida es una defensa adicional, no una garantía de que se reconozca cualquier secreto imaginable.

Protege los informes y los directorios de estado con los permisos adecuados, especialmente si contienen información sobre la estructura o los riesgos de una aplicación.

## Limitaciones conocidas

El análisis estático tiene límites inherentes. Los principales son:

- **No ejecuta la aplicación.** No verifica por sí mismo permisos efectivos, configuración desplegada, rutas accesibles desde Internet ni explotabilidad real.
- **Resolución interprocedimental parcial.** Sigue dependencias de parámetros y retornos en métodos locales, llamadas estáticas resolubles y métodos de instancia con nombre único. No propaga de forma general la contaminación de un argumento del llamador hasta cualquier operación sensible dentro del método llamado; tampoco resuelve despacho dinámico, aliases dinámicos, factories arbitrarias ni autowiring.
- **Flujo de control aproximado.** Modela ramas, expresiones condicionales y bucles, pero no construye un grafo de flujo de control completo. Algunas rutas de salida, excepciones y efectos complejos pueden quedar fuera.
- **Estado de objetos limitado.** La identidad de objetos locales y algunos alias directos se siguen de forma conservadora. Parámetros de objetos, factories, retornos y alias complejos no se resuelven completamente.
- **Validaciones por lista blanca.** Comprobaciones previas como `in_array($x, [...], true)` o `ctype_digit($x)` seguidas de `return` no eliminan la contaminación de la variable; esos casos se señalan y deben revisarse a mano.
- **Configuración dinámica.** No puede conocer con certeza valores construidos en tiempo de ejecución ni todas las decisiones de configuración de cada aplicación.
- **Frameworks y versiones.** Las comprobaciones específicas se han probado para Laravel 11–13 y CakePHP 4–5. En otras versiones puede haber diferencias de comportamiento.
- **Falsos positivos y negativos.** Una heurística conservadora puede señalar un patrón que la aplicación protege por otros medios o no detectar un flujo que no consigue resolver.
- **Límites de exploración.** El recorrido de código está limitado a 20.000 ficheros, 32 niveles y 2 MiB por fichero PHP. La revisión de exposición pública tiene sus propios límites. Los ficheros omitidos, errores y recorridos truncados se notifican para no presentar un análisis parcial como completo.
- **Dependencias.** Con `composer.lock` se comprueba la versión exacta instalada. Sin él solo se revisan las versiones que permite `composer.json`. La consulta de avisos remotos necesita `--con-red`.

Consulta los avisos del informe antes de interpretar el resultado como completo. Un análisis sin hallazgos no equivale a ausencia de vulnerabilidades.

## Desarrollo y pruebas

Clona el repositorio e instala las dependencias:

```bash
git clone https://github.com/mgomezbuceta/scaner-php.git
cd scaner-php
composer install
```

Ejecuta la batería de regresión:

```bash
php tests/ejecutar.php
```

Valida la configuración de Composer y el código PHP:

```bash
composer validate --strict
find src tests -name '*.php' -print0 | xargs -0 -n1 php -l
```

Los proyectos de `tests/fixtures` contienen casos vulnerables y seguros de forma intencionada. Se utilizan para comprobar tanto detecciones como regresiones y falsos positivos. No deben desplegarse ni utilizarse como código de aplicación.

El workflow de GitHub Actions ejecuta las comprobaciones con PHP 8.3, 8.4 y 8.5, valida Composer, realiza `composer audit`, ejecuta las pruebas de regresión y verifica también una instalación con `--no-dev`.

## Contribuir

Las ramas de trabajo parten de `develop`, se nombran según su propósito (`feat/*`, `fix/*`, `docs/*`, etc.) y se integran en `develop` mediante pull requests. `main` solo recibe versiones publicables, mediante una pull request desde `develop`.

Para proponer una mejora:

1. Describe el problema y aporta un caso reproducible.
2. Añade pruebas para el comportamiento vulnerable y para el caso seguro equivalente cuando corresponda.
3. Evita introducir dependencias o complejidad que no aporten una mejora demostrable.
4. Ejecuta las pruebas antes de abrir la pull request.

Se priorizan las correcciones de defectos, la reducción de falsos positivos y negativos y la compatibilidad con proyectos PHP variados. No se pretende convertir el analizador en un framework ni añadir heurísticas ligadas a una única aplicación.

## Licencia

Este proyecto se distribuye bajo licencia [MIT](LICENSE).
