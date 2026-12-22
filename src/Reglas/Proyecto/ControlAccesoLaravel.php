<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Expr\StaticCall;
use PhpParser\Node\Stmt\ClassMethod;
use PhpParser\Node\Stmt\If_;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;
use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;
use ScanerPhp\Reglas\Proyecto\AutorizacionDelegadaLaravel;

/** Heurísticas de autorización, IDOR y autenticación para aplicaciones Laravel. */
final class ControlAccesoLaravel extends ReglaProyectoBase
{
    private array $bloquesRol = [];

    public function id(): string { return 'CONTROL_ACCESO_LARAVEL'; }
    public function titulo(): string { return 'Control de acceso Laravel'; }

    protected function revisar(): void
    {
        if (!$this->proyecto->esLaravel()) return;

        $this->revisarBypassLdap();
        $this->revisarSeeder();

        // Laravel permite registrar rutas desde cualquier ServiceProvider.
        // Las aplicaciones modulares suelen usar app/Modules/*/Routes/*.php,
        // por lo que limitarse a routes/web.php deja fuera casi toda su API web.
        foreach ($this->archivosDeRutas() as $fichero => $rutas) {
            $this->bloquesRol = $this->extraerBloquesRol($rutas);
            $this->revisarRutasActividad($fichero, $rutas);
            $this->revisarPropiedadActividad($fichero, $rutas);
            $this->revisarPinesPublicos($fichero, $rutas);
            $this->revisarAsignacionRol($rutas);
            $this->revisarRateLimitLogin($fichero, $rutas);
            $this->revisarEscriturasEnClosures($fichero, $rutas);
        }
    }

    /** @return array<string, string> */
    private function archivosDeRutas(): array
    {
        $raiz = rtrim($this->proyecto->ruta, DIRECTORY_SEPARATOR);
        $archivos = [];

        foreach (['routes', 'app/Modules'] as $directorioRelativo) {
            $directorioAbsoluto = $raiz . DIRECTORY_SEPARATOR . $directorioRelativo;
            if (!is_dir($directorioAbsoluto)) continue;

            $iterador = new \RecursiveIteratorIterator(
                new \RecursiveCallbackFilterIterator(
                    new \RecursiveDirectoryIterator($directorioAbsoluto, \FilesystemIterator::SKIP_DOTS),
                    static function (\SplFileInfo $actual) use ($directorioRelativo): bool {
                        if ($actual->isLink()) return false;
                        if ($actual->isDir()) {
                            $nombre = $actual->getFilename();
                            if (in_array($nombre, ['vendor', 'node_modules', 'storage', 'tests', '.git'], true)) {
                                return false;
                            }
                            if ($directorioRelativo === 'app/Modules') {
                                $relativa = str_replace('\\', '/', $actual->getPathname());
                                $partes = explode('/Modules/', $relativa, 2);
                                $resto = $partes[1] ?? '';
                                $profundidad = substr_count(trim($resto, '/'), '/');
                                return $profundidad <= 0 || $nombre === 'Routes';
                            }
                            return true;
                        }

                        if (!$actual->isFile() || !str_ends_with($actual->getFilename(), '.php')) return false;
                        if ($directorioRelativo === 'routes') return true;
                        return basename(dirname($actual->getPathname())) === 'Routes';
                    }
                )
            );

            foreach ($iterador as $fichero) {
                $relativa = str_replace(
                    DIRECTORY_SEPARATOR,
                    '/',
                    ltrim(substr($fichero->getPathname(), strlen($raiz)), DIRECTORY_SEPARATOR)
                );
                $contenido = $this->proyecto->leer($relativa);
                if ($contenido !== null) $archivos[$relativa] = $contenido;
            }
        }

        ksort($archivos);
        return $archivos;
    }

    /**
     * Las rutas definidas con closures no pasan por FormRequest ni por el
     * middleware de autorización de un controlador. Avisar cuando la propia
     * closure modifica datos y no contiene una comprobación explícita.
     */
    private function revisarEscriturasEnClosures(string $ficheroRutas, string $rutas): void
    {
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($rutas);
            if ($ast === null) return;
        } catch (\Throwable) {
            return;
        }

        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($ast, StaticCall::class) as $llamada) {
            if (!$llamada->class instanceof \PhpParser\Node\Name
                || !$llamada->name instanceof \PhpParser\Node\Identifier
                || strtolower($llamada->class->getLast()) !== 'route'
                || !in_array(strtolower($llamada->name->toString()), ['post', 'put', 'patch', 'delete', 'match', 'any'], true)) {
                continue;
            }

            $closure = null;
            foreach ($llamada->args as $argumento) {
                if ($argumento instanceof \PhpParser\Node\Arg && $argumento->value instanceof Closure) {
                    $closure = $argumento->value;
                    break;
                }
            }
            if ($closure === null || $closure->stmts === null) continue;

            $ruta = '';
            if (($llamada->args[0] ?? null) instanceof \PhpParser\Node\Arg) {
                $valorRuta = $llamada->args[0]->value;
                if ($valorRuta instanceof \PhpParser\Node\Scalar\String_) {
                    $ruta = $valorRuta->value;
                }
            }

            $escritura = false;
            foreach ($finder->findInstanceOf($closure->stmts, MethodCall::class) as $metodo) {
                if ($metodo->name instanceof \PhpParser\Node\Identifier && in_array(strtolower($metodo->name->toString()), [
                    'update', 'delete', 'save', 'forcedelete', 'increment', 'decrement',
                ], true)) {
                    $escritura = true;
                    break;
                }
            }
            if (!$escritura) {
                foreach ($finder->findInstanceOf($closure->stmts, StaticCall::class) as $metodo) {
                    if ($metodo->class instanceof \PhpParser\Node\Name
                        && $metodo->name instanceof \PhpParser\Node\Identifier
                        && strtolower($metodo->class->getLast()) === 'db'
                        && in_array(strtolower($metodo->name->toString()), ['insert', 'update', 'delete', 'statement', 'unprepared'], true)) {
                        $escritura = true;
                        break;
                    }
                }
            }
            if (!$escritura && preg_match('/(?:eliminar|delete|destroy|remove|actualizar|update|guardar|save|toggle|activar|desactivar|active|activo|inactiv|enable|disable)/i', $ruta)) {
                foreach ($finder->findInstanceOf($closure->stmts, MethodCall::class) as $metodo) {
                    if ($metodo->name instanceof \PhpParser\Node\Identifier && strtolower($metodo->name->toString()) === 'execute') {
                        $escritura = true;
                        break;
                    }
                }
            }
            if (!$escritura) continue;

            $texto = (new Standard())->prettyPrint($closure->stmts);
            if (preg_match('/Gate::(?:authorize|allows|denies)\s*\(|->authorize\s*\(|->can\s*\(|\bcan\s*\(/i', $texto)
                || AutorizacionDelegadaLaravel::tieneAutorizacionDelegada($this->proyecto, $closure, $ast)) {
                continue;
            }

            $this->reportar(
                Severidad::MEDIA,
                $ficheroRutas,
                $closure->getStartLine(),
                "La ruta {$ruta} modifica datos dentro de una closure, pero no se aprecia una comprobación de autorización dentro de ella. El middleware de autenticación o acceso al módulo no necesariamente limita la acción de escritura.",
                'Comprueba el permiso de la acción (crear, editar o borrar) mediante Gate/Policy, FormRequest o un servicio que aplique esa autorización. Verifica también que ningún middleware personalizado sustituya esta comprobación.',
                null,
                Certeza::POTENCIAL,
                TipoHallazgo::RECOMENDACION,
            );
        }
    }

    private function revisarBypassLdap(): void
    {
        $ldap = $this->proyecto->leer('app/Services/LdapAuthService.php') ?? '';
        $auth = $this->proyecto->leer('app/Http/Controllers/Auth/AuthController.php') ?? '';
        if (!preg_match('/\$testUsers\s*=\s*\[/i', $ldap)
            || !preg_match('/in_array\s*\(\s*\$username\s*,\s*\$testUsers/i', $ldap)
            || !preg_match('/[\'\"]test_mode[\'\"]\s*=>\s*true/i', $ldap)
            || preg_match('/app\(\)->environment|config\s*\(\s*[\'\"]app\.env|env\s*\(\s*[\'\"]APP_ENV/i', $ldap . "\n" . $auth)
            || !str_contains($auth, 'test_mode') || !str_contains($auth, 'Auth::login($user)')) {
            return;
        }
        $inicio = strpos($auth, 'test_mode');
        $login = strpos($auth, 'Auth::login($user)', $inicio === false ? 0 : $inicio);
        $tramo = $inicio !== false && $login !== false ? substr($auth, $inicio, $login - $inicio) : '';
        if ($tramo !== '' && !str_contains($tramo, 'Hash::check') && !str_contains($tramo, 'Auth::validate')) {
            $this->reportar(
                Severidad::CRITICA,
                'app/Services/LdapAuthService.php',
                $this->lineaDe($ldap, '/\$testUsers\s*=/i'),
                'Existe una lista fija de usuarios de prueba que obtiene SUCCESS sin validar contraseña ni limitarse al entorno local; AuthController usa test_mode para iniciar sesión en la cuenta encontrada.',
                'Elimina el bypass o protégelo con una condición de entorno local no desplegable y exige siempre validar la contraseña antes de Auth::login().',
                null,
                Certeza::PROBABLE,
            );
        }
    }

    private function revisarRutasActividad(string $ficheroRutas, string $rutas): void
    {
        $controlador = $this->proyecto->leer('app/Http/Controllers/Admin/ActividadController.php') ?? '';
        if ($controlador === '') return;
        preg_match_all('/Route::get\s*\(\s*([\'\"])([^\'\"]+)\1\s*,\s*\[\s*ActividadController::class\s*,\s*([\'\"])([A-Za-z_]\w*)\3\s*\]\s*\)/', $rutas, $coincidencias, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);
        foreach ($coincidencias as $coincidencia) {
            $ruta = $coincidencia[2][0];
            $accion = $coincidencia[4][0];
            $lineaCompleta = $coincidencia[0][0];
            if ($this->estaEnGrupoRol($lineaCompleta)) continue;
            if (!in_array($accion, ['index', 'extended', 'worked', 'actived', 'exportDailyPdf', 'exportUserPdf', 'exportWorkedPdf', 'exportMonthlyPdf'], true)) continue;
            $metodo = $this->buscarMetodo($controlador, $accion);
            if ($metodo !== null && $this->tieneControlAcceso($metodo)) continue;
            $tieneId = str_contains($ruta, '{userId}') || str_contains($ruta, '{id}');
            $severidad = $tieneId ? Severidad::ALTA : Severidad::MEDIA;
            $descripcion = $tieneId
                ? "La ruta '{$ruta}' permite seleccionar un usuario mediante parámetro, pero la acción '{$accion}' no muestra una comprobación de propiedad o rol antes de consultar/exportar sus datos. Posible IDOR."
                : "La ruta '{$ruta}' expone la acción '{$accion}' bajo autenticación general, sin middleware de rol; la acción consulta o exporta datos de actividad de múltiples usuarios. Revisar si el rol empleado debe tener acceso global.";
            $this->reportar(
                $severidad,
                $ficheroRutas,
                $this->lineaDe($rutas, '/' . preg_quote(trim($ruta, '/'), '/') . '/'),
                $descripcion,
                'Añade middleware/política de rol para vistas globales y comprueba en servidor que el usuario autenticado puede consultar el user_id solicitado. No confíes en ocultar filtros en la interfaz.',
                trim($lineaCompleta)
            );
        }
    }

    /**
     * El middleware de rol no sustituye al control de propiedad del recurso.
     * En particular, una ruta admin/responsable puede seguir siendo IDOR si
     * el controlador acepta un identificador ajeno sin aplicar una policy.
     */
    private function revisarPropiedadActividad(string $ficheroRutas, string $rutas): void
    {
        $admin = 'app/Http/Controllers/Admin/ActividadController.php';
        $raiz = 'app/Http/Controllers/ActividadController.php';
        $usaAdmin = preg_match('/use\\s+App\\\\Http\\\\Controllers\\\\Admin\\\\ActividadController(?:\\s+as\\s+([A-Za-z_]\\w*))?\\s*;/i', $rutas, $importAdmin) === 1;
        $usaRaiz = preg_match('/use\\s+App\\\\Http\\\\Controllers\\\\ActividadController(?:\\s+as\\s+([A-Za-z_]\\w*))?\\s*;/i', $rutas, $importRaiz) === 1;
        $aliasControlador = $usaAdmin ? ($importAdmin[1] ?? '') : ($importRaiz[1] ?? '');
        if ($aliasControlador !== '') {
            $rutas = preg_replace('/\\b' . preg_quote($aliasControlador, '/') . '::class\\b/', 'ActividadController::class', $rutas) ?? $rutas;
        }
        if ($usaAdmin && !$usaRaiz) {
            $rutaControlador = $admin;
        } elseif ($usaRaiz && !$usaAdmin) {
            $rutaControlador = $raiz;
        } else {
            // Sin import inequívoco solo se analiza si existe un único candidato.
            $existeAdmin = $this->proyecto->leer($admin);
            $existeRaiz = $this->proyecto->leer($raiz);
            if (($existeAdmin !== null) === ($existeRaiz !== null)) return;
            $rutaControlador = $existeAdmin !== null ? $admin : $raiz;
        }
        $controlador = $this->proyecto->leer($rutaControlador) ?? '';
        if ($controlador === '') return;

        $rutas = $this->expandirRutasResource($rutas);
        $rutas = $this->expandirRutasController($rutas);

        $patron = "~Route::(?:get|post|put|patch|delete)\\s*\\(\\s*([\\x22'])([^\\x22']+)\\1\\s*,\\s*\\[\\s*ActividadController::class\\s*,\\s*([\\x22'])([A-Za-z_]\\w*)\\3\\s*\\]\\s*\\)(?:\\s*->middleware\\s*\\([^;]*\\))?~i";
        preg_match_all($patron, $rutas, $coincidencias, PREG_SET_ORDER | PREG_OFFSET_CAPTURE);

        foreach ($coincidencias as $coincidencia) {
            $ruta = $coincidencia[2][0];
            $accion = $coincidencia[4][0];
            $metodosSensibles = ['correct', 'correctOwned', 'delete', 'destroy', 'update', 'exportUserPdf'];
            if (!in_array($accion, $metodosSensibles, true)) continue;
            if (!preg_match('/\\{[A-Za-z_]\\w*\\}/i', $ruta)) continue;

            $metodo = $this->buscarMetodo($controlador, $accion);
            if ($metodo === null || $metodo->stmts === null) continue;
            $texto = $this->textoMetodo($controlador, $metodo);

            // Aceptar controles explícitos de propietario o policies/gates.
            $compruebaPropietario =
                preg_match('/\$([A-Za-z_]\w*)\s*=\s*[^;]*(?:findOrFail|firstOrFail|find)\s*\([^;]*;[\s\S]*?\$\1\s*->\s*(?:user_id|owner_id|created_by|userId)\s*(?:===?|!==?)\s*(?:auth\(\)->user\(\)->id|auth\(\)->id\(\)|Auth::id\(\)|\$request->user\(\)->id)/i', $texto)
                || preg_match('/(?:where|whereHas)\s*\([^;]*(?:user_id|owner_id|created_by)[^;]*(?:auth\(\)->id\(\)|Auth::id\(\)|request\(\)->user\(\)->id)/is', $texto)
                || $this->policyAutorizaRegistro($texto)
                || $this->rutaTieneMiddlewareCan($rutas, $coincidencia[0][0]);

            if ($compruebaPropietario) continue;

            $severidad = in_array($accion, ['correct', 'delete', 'destroy', 'update'], true)
                ? Severidad::ALTA : Severidad::MEDIA;
            $certeza = in_array($accion, ['correct', 'delete', 'destroy', 'update'], true)
                ? Certeza::PROBABLE : Certeza::POTENCIAL;

            $this->reportar(
                $severidad,
                $rutaControlador,
                $metodo->getStartLine(),
                "La acción '{$accion}' recibe un identificador desde la ruta '{$ruta}', pero no se aprecia una comprobación de propiedad del registro ni una policy. El middleware de rol limita quién entra, pero no demuestra que el registro pertenezca al ámbito permitido. Posible IDOR.",
                'Comprueba en el servidor que el registro pertenece al usuario/ámbito autorizado, o aplica una Policy/Gate que incluya esa validación. No confíes únicamente en middleware de rol.',
                null,
                $certeza,
            );
        }
    }

    /**
     * Expande Route::resource/apiResource para que las acciones convencionales
     * entren en el mismo análisis IDOR que las rutas declaradas individualmente.
     * Solo se expanden controladores explícitos; no se adivina el destino.
     */
    private function expandirRutasResource(string $rutas): string
    {
        $patron = "~Route::(apiResource|resource)\\s*\\(\\s*([\\\"']) ([^\\\"']+)\\2\\s*,\\s*ActividadController::class\\s*\\)~ix";
        if (!preg_match_all($patron, $rutas, $recursos, PREG_SET_ORDER)) return $rutas;

        foreach ($recursos as $recurso) {
            $api = strtolower($recurso[1]) === 'apiresource';
            $base = '/' . trim($recurso[3], '/');
            $parametro = $this->singularizarParametro($recurso[3]);
            $id = '{' . $parametro . '}';
            $generadas = [
                "Route::get('{$base}', [ActividadController::class, 'index']);",
                "Route::post('{$base}', [ActividadController::class, 'store']);",
                "Route::get('{$base}/{$id}', [ActividadController::class, 'show']);",
                "Route::put('{$base}/{$id}', [ActividadController::class, 'update']);",
                "Route::patch('{$base}/{$id}', [ActividadController::class, 'update']);",
                "Route::delete('{$base}/{$id}', [ActividadController::class, 'destroy']);",
            ];
            if (!$api) {
                array_unshift($generadas, "Route::get('{$base}/create', [ActividadController::class, 'create']);");
                $generadas[] = "Route::get('{$base}/{$id}/edit', [ActividadController::class, 'edit']);";
            }
            $rutas = str_replace($recurso[0], implode("\\n", $generadas), $rutas);
        }
        return $rutas;
    }

    /**
     * Convierte acciones abreviadas dentro de Route::controller() en
     * declaraciones explícitas. Se usa tokenización para localizar el cierre
     * real de la closure, incluso cuando contiene grupos anidados.
     */
    private function expandirRutasController(string $rutas): string
    {
        $patron = '~Route::controller\\s*\\(\\s*ActividadController::class\\s*\\)\\s*->\\s*group\\s*\\(\\s*function\\s*\\([^)]*\\)\\s*\\{~i';
        if (!preg_match_all($patron, $rutas, $grupos, PREG_OFFSET_CAPTURE)) return $rutas;

        for ($i = count($grupos[0]) - 1; $i >= 0; $i--) {
            $declaracion = $grupos[0][$i][0];
            $inicio = $grupos[0][$i][1] + strlen($declaracion) - 1;
            $tokens = token_get_all('<?php ' . substr($rutas, $inicio));
            $profundidad = 0;
            $desplazamiento = -6;
            $fin = null;
            foreach ($tokens as $token) {
                $texto = is_array($token) ? $token[1] : $token;
                if ($texto === '{') $profundidad++;
                elseif ($texto === '}') {
                    $profundidad--;
                    if ($profundidad === 0) {
                        $fin = $inicio + $desplazamiento;
                        break;
                    }
                }
                $desplazamiento += strlen($texto);
            }
            if ($fin === null) continue;

            $cuerpo = substr($rutas, $inicio + 1, $fin - $inicio - 1);
            $acciones = '~Route::(get|post|put|patch|delete|options|any)\\s*\\(\\s*(["\\x27])([^"\\x27]+)\\2\\s*,\\s*(["\\x27])([A-Za-z_]\\w*)\\4\\s*\\)~i';
            $cuerpo = preg_replace_callback($acciones, static function (array $m): string {
                return "Route::{$m[1]}('{$m[3]}', [ActividadController::class, '{$m[5]}'])";
            }, $cuerpo) ?? $cuerpo;
            $rutas = substr_replace($rutas, $cuerpo, $inicio + 1, $fin - $inicio - 1);
        }
        return $rutas;
    }

    private function singularizarParametro(string $recurso): string
    {
        $segmento = str_replace('-', '_', basename(trim($recurso, '/')));
        if (str_ends_with($segmento, 'ies')) return substr($segmento, 0, -3) . 'y';
        if (str_ends_with($segmento, 's') && strlen($segmento) > 1) return substr($segmento, 0, -1);
        return $segmento;
    }

    private function revisarPinesPublicos(string $ficheroRutas, string $rutas): void
    {
        $web = $this->proyecto->leer('app/Http/Controllers/WebController.php') ?? '';
        if ($web === '') return;

        foreach (['/get-last-registry', '/add-registry'] as $ruta) {
            $patron = '/Route::post\s*\(\s*[\'"]' . preg_quote($ruta, '/') . '[\'"]\s*,\s*\[\s*WebController::class\s*,\s*[\'"]([A-Za-z_]\w*)[\'"]\s*\]\s*\)\s*;/i';
            if (!preg_match($patron, $rutas, $m, PREG_OFFSET_CAPTURE)) continue;
            if (str_contains(strtolower($m[0][0]), 'throttle')) continue;

            // No atribuir una vulnerabilidad a una ruta rota que apunta a un método inexistente.
            $metodo = $this->buscarMetodo($web, $m[1][0]);
            if ($metodo === null || $metodo->stmts === null) continue;
            $cuerpo = $this->textoMetodo($web, $metodo);
            if (!preg_match('/size\s*:\s*4/i', $cuerpo)
                || !preg_match('/where\s*\(\s*[\'"]pin[\'"]\s*,/i', $cuerpo)) {
                continue;
            }

            $this->reportar(
                Severidad::ALTA,
                $ficheroRutas,
                $this->lineaDe($rutas, '/' . preg_quote($ruta, '/') . '/'),
                "La ruta pública '{$ruta}' ejecuta una operación autenticada con un PIN de cuatro cifras y no declara limitación de intentos en la ruta.",
                'Aplica throttle por IP y por identidad/PIN, añade retardos progresivos y monitoriza intentos fallidos. Valora aumentar la entropía del PIN si el modelo de uso lo permite.',
                trim($m[0][0]),
                Certeza::PROBABLE,
            );
        }
    }

    private function revisarAsignacionRol(string $rutas): void
    {
        $usuarios = $this->proyecto->leer('app/Http/Controllers/Admin/UsersController.php') ?? '';
        if ($usuarios === '' || !preg_match('/Route::put\s*\(\s*[\'\"]\/users\/\{id\}[\'\"][^;]*UsersController::class[^;]*[\'\"]update[\'\"]/i', $rutas, $ruta)) return;
        if (!$this->estaEnGrupoConResponsable($rutas, $ruta[0])) return;
        $metodo = $this->buscarMetodo($usuarios, 'update');
        if ($metodo === null) return;
        $texto = $this->textoMetodo($usuarios, $metodo);
        if (!preg_match('/role_id/', $texto) || !preg_match('/\$user\s*->\s*update\s*\(/', $texto)) return;
        if (preg_match('/auth\(\)->user\(\)->role_id|isAdmin|Gate::authorize|authorize\s*\(/i', $texto)) return;
        $this->reportar(
            Severidad::ALTA,
            'app/Http/Controllers/Admin/UsersController.php',
            $metodo->getStartLine(),
            'La acción update acepta role_id y está disponible para admin y responsable, pero no se aprecia una restricción adicional que impida a un responsable asignar el rol administrador.',
            'Restringe los cambios de role_id al administrador en servidor; no basta con ocultar opciones en el formulario ni con validar que el rol exista.',
            null,
            Certeza::PROBABLE,
        );
    }

    private function revisarSeeder(): void
    {
        $seeder = $this->proyecto->leer('database/seeders/DatabaseSeeder.php') ?? '';
        if (preg_match('/bcrypt\s*\(\s*[\'\"][^\'\"]+[\'\"]\s*\)/i', $seeder)
            && preg_match('/[\'\"]pin[\'\"]\s*=>\s*[\'\"]\d{4}[\'\"]/', $seeder)
            && preg_match('/[\'\"]role_id[\'\"]\s*=>\s*1/', $seeder)
            && !preg_match('/app\(\)->environment|config\s*\(\s*[\'\"]app\.env/i', $seeder)) {
            $this->reportar(
                Severidad::ALTA,
                'database/seeders/DatabaseSeeder.php',
                $this->lineaDe($seeder, '/bcrypt\s*\(/i'),
                'DatabaseSeeder crea una cuenta administradora con contraseña y PIN literales. Si se ejecuta en producción, las credenciales conocidas permiten acceso privilegiado.',
                'No siembres credenciales conocidas en producción. Genera credenciales aleatorias de un solo uso y obliga a cambiarlas en el primer acceso.',
                null,
                Certeza::POTENCIAL,
                TipoHallazgo::RIESGO_CONFIGURACION,
            );
        }
    }

    private function revisarRateLimitLogin(string $ficheroRutas, string $rutas): void
    {
        if (!preg_match('/Route::post\s*\(\s*[\'\"]\/admin\/login[\'\"][^;]*\);/i', $rutas, $m, PREG_OFFSET_CAPTURE)
            || str_contains(strtolower($m[0][0]), 'throttle')) return;
        $limitadores = str_contains($this->proyecto->leer('bootstrap/app.php') ?? '', 'throttle');
        $raizProveedores = $this->proyecto->rutaAbsoluta('app/Providers');
        if (!$limitadores && is_dir($raizProveedores)) {
            $iterador = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($raizProveedores, \FilesystemIterator::SKIP_DOTS));
            foreach ($iterador as $fichero) {
                if ($fichero->isFile() && str_ends_with($fichero->getFilename(), '.php')) {
                    $relativa = ltrim(substr($fichero->getPathname(), strlen($this->proyecto->ruta)), '/');
                    if (str_contains($this->proyecto->leer($relativa) ?? '', 'RateLimiter::for')) {
                        $limitadores = true;
                        break;
                    }
                }
            }
        }
        if (!$limitadores) {
            $this->reportar(
                Severidad::MEDIA,
                $ficheroRutas,
                $this->lineaDe($rutas, '/\/admin\/login/'),
                'El endpoint de login no declara throttle y no se encuentra una política RateLimiter::for en los proveedores revisados; facilita ataques de fuerza bruta contra cuentas locales o LDAP.',
                'Aplica throttle al login con claves por IP y usuario, límites progresivos y registro/alertas de intentos fallidos.',
                trim($m[0][0]),
                Certeza::POTENCIAL,
                TipoHallazgo::RECOMENDACION,
            );
        }
    }

    /** @return list<string> */
    private function extraerBloquesRol(string $rutas): array
    {
        preg_match_all('/Route::middleware\s*\(\s*[\'\"]role:[^\'\"]+[\'\"]\s*\)->group\s*\(\s*function\s*\(\)\s*\{([\s\S]*?)^\s{4}\}\);/m', $rutas, $m);
        return $m[1] ?? [];
    }

    private function estaEnGrupoRol(string $ruta): bool
    {
        foreach ($this->bloquesRol as $bloque) if (str_contains($bloque, $ruta)) return true;
        return false;
    }

    private function estaEnGrupoConResponsable(string $rutas, string $ruta): bool
    {
        preg_match_all('/Route::middleware\s*\(\s*[\'\"]role:([^\'\"]+)[\'\"]\s*\)->group\s*\(\s*function\s*\(\)\s*\{([\s\S]*?)^\s{4}\}\);/m', $rutas, $grupos, PREG_SET_ORDER);
        foreach ($grupos as $grupo) {
            if (str_contains($grupo[2], $ruta) && preg_match('/\bresponsable\b/i', $grupo[1])) return true;
        }
        return false;
    }

    /** Un Gate/Policy solo cuenta si autoriza un registro cargado, no cualquier permiso. */
    private function policyAutorizaRegistro(string $texto): bool
    {
        if (!preg_match('/(?:->|::)?(?:authorize|can)\s*\(\s*[^,]+,\s*\$([A-Za-z_]\w*)/i', $texto, $m)) {
            return false;
        }
        $variable = preg_quote($m[1], '/');
        return preg_match('/\$' . $variable . '\s*=\s*[^;]*(?:findOrFail|firstOrFail|find|where)\s*\([^;]*\$(?:id|userId)\b/is', $texto) === 1;
    }

    /** Un middleware can solo protege propiedad si autoriza el parámetro del recurso de esa ruta. */
    private function rutaTieneMiddlewareCan(string $rutas, string $declaracion): bool
    {
        if (preg_match('/->middleware\\s*\\(\\s*[\'"]([^\'"]*)[\'"]/', $declaracion, $directo)
            && $this->middlewareCanVinculaParametro($directo[1], $declaracion)) {
            return true;
        }

        $patronGrupo = '/Route::middleware\\s*\\(\\s*(?:[\'"]([^\'"]*)[\'"]|\\[([^\\]]*)\\])\\s*\\)\\s*->group\\s*\\(\\s*function\\s*\\([^)]*\\)\\s*\\{([\\s\\S]*?)^\\s*\\}\\s*\\);/im';
        if (!preg_match_all($patronGrupo, $rutas, $grupos, PREG_SET_ORDER)) return false;
        foreach ($grupos as $grupo) {
            if (!str_contains($grupo[3], trim($declaracion))) continue;
            $middleware = $grupo[1] !== '' ? $grupo[1] : $grupo[2];
            if ($this->middlewareCanVinculaParametro($middleware, $declaracion)) return true;
        }
        return false;
    }

    private function middlewareCanVinculaParametro(string $middleware, string $declaracion): bool
    {
        if (!preg_match('/(?:^|[,\\s])can:[A-Za-z_]\\w*\\s*,\\s*([A-Za-z_]\\w*)/', $middleware, $m)) {
            return false;
        }
        $parametro = preg_quote($m[1], '/');
        return preg_match('/\\{\\s*' . $parametro . '(?:\\s*:[^}]+)?\\s*\\}/', $declaracion) === 1;
    }

    private function buscarMetodo(string $contenido, string $nombre): ?ClassMethod
    {
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
            if ($ast === null) return null;
            foreach ((new NodeFinder())->findInstanceOf($ast, ClassMethod::class) as $metodo) {
                if (strcasecmp($metodo->name->toString(), $nombre) === 0) return $metodo;
            }
        } catch (\Throwable) {
        }
        return null;
    }

    private function textoMetodo(string $contenido, ClassMethod $metodo): string
    {
        $inicio = $metodo->getStartFilePos();
        $fin = $metodo->getEndFilePos();
        return $inicio >= 0 && $fin >= $inicio ? substr($contenido, $inicio, $fin - $inicio + 1) : '';
    }

    private function tieneControlAcceso(ClassMethod $metodo): bool
    {
        if ($metodo->stmts === null) return false;
        $impresora = new Standard();
        foreach ((new NodeFinder())->findInstanceOf($metodo->stmts, If_::class) as $condicional) {
            $condicion = $impresora->prettyPrintExpr($condicional->cond);
            if (preg_match('/role_id|Gate::|authorize\s*\(/i', $condicion)
                || preg_match('/(?:===?|!==?)\s*(?:auth\(\)->id\s*\(\)|Auth::id\s*\()|(?:auth\(\)->id\s*\(\)|Auth::id\s*\()\s*(?:===?|!==?)/i', $condicion)) return true;
        }
        return false;
    }
}
