<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;

/**
 * Heurísticas de seguridad de autenticación LDAP y transporte de credenciales.
 *
 * Son señales estáticas: no prueban por sí solas que el endpoint sea explotable.
 */
final class SeguridadIdentidad extends ReglaProyectoBase
{
    public function id(): string { return 'SEGURIDAD_IDENTIDAD'; }
    public function titulo(): string { return 'Autenticación LDAP y gestión de sesión'; }

    protected function revisar(): void
    {
        if (!$this->proyecto->esLaravel() && !$this->proyecto->esCake()) {
            return;
        }

        $this->revisarLdap();
        $this->revisarBypassCake();
        $this->revisarRegeneracionSesion();
        $this->revisarEnvDistribuido();
    }

    private function revisarLdap(): void
    {
        // LDAP puede implementarse en servicios, repositorios, controladores o helpers.
        // Limitar la búsqueda a tres nombres conocidos produce falsos negativos.
        $explorador = new \ScanerPhp\Nucleo\ExploradorArchivos($this->proyecto->ruta, true);
        foreach ($explorador->ficheros() as $fichero) {
            $contenido = $this->proyecto->leer($fichero);
            if ($contenido === null || !preg_match('/\bldap_(?:search|connect|bind)\s*\(/i', $contenido)) {
                continue;
            }
            $this->revisarFiltroLdap($fichero, $contenido);
            $this->revisarTransporteLdap($fichero, $contenido);
        }
    }

    private function revisarFiltroLdap(string $fichero, string $contenido): void
    {
        $patron = '/\bldap_search\s*\(\s*[^,]+,\s*(?:\'[^\']*\'|"[^"]*"|[^,]+),\s*(.*?)\)\s*;/is';
        if (!preg_match_all($patron, $contenido, $llamadas, PREG_OFFSET_CAPTURE)) {
            return;
        }

        foreach ($llamadas[1] as [$expresion, $offset]) {
            $expresion = trim($expresion);
            if ($this->filtroLdapSeguro($expresion, $contenido, $offset, [], $this->rangoScopeLdap($contenido, $offset))) {
                continue;
            }
            // Solo avisamos cuando existe contenido dinámico. Un filtro literal no
            // interpolado no puede ser LDAP injection por sí mismo.
            if (!preg_match('/\$[A-Za-z_][A-Za-z0-9_]*(?:\s*->\s*[A-Za-z_][A-Za-z0-9_]*)?/', $expresion)) {
                continue;
            }
            $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
            $this->reportar(
                Severidad::ALTA,
                $fichero,
                $linea,
                'El filtro entregado a ldap_search() contiene valores dinámicos cuyo escape LDAP no puede demostrarse en el punto de uso. Si alguno procede de la petición, puede permitir LDAP filter injection.',
                'Escapa cada valor externo con ldap_escape($valor, \'\', LDAP_ESCAPE_FILTER) y utiliza en el filtro exclusivamente el valor escapado. Revisa también los parámetros recibidos por el método.',
                null,
                Certeza::PROBABLE
            );
        }
    }

    /** Devuelve el ámbito léxico que contiene la llamada LDAP. */
    private function rangoScopeLdap(string $contenido, int $offset): array
    {
        try {
            $ast = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
            if ($ast === null) return [0, 0];
            $tipos = [
                \PhpParser\Node\Stmt\ClassMethod::class,
                \PhpParser\Node\Stmt\Function_::class,
                \PhpParser\Node\Expr\Closure::class,
                \PhpParser\Node\Expr\ArrowFunction::class,
            ];
            $candidatos = (new \PhpParser\NodeFinder())->find($ast, static function ($n) use ($tipos, $offset): bool {
                if (!is_object($n)) return false;
                foreach ($tipos as $tipo) {
                    if ($n instanceof $tipo && $n->getStartFilePos() <= $offset && $n->getEndFilePos() >= $offset) return true;
                }
                return false;
            });
            if ($candidatos === []) return [0, strlen($contenido)];
            usort($candidatos, static fn ($a, $b) =>
                ($a->getEndFilePos() - $a->getStartFilePos()) <=> ($b->getEndFilePos() - $b->getStartFilePos())
            );
            return [$candidatos[0]->getStartFilePos(), $candidatos[0]->getEndFilePos()];
        } catch (\Throwable) {
            return [0, 0];
        }
    }

    /**
     * Comprueba el valor que llega al sink, no si el nombre de una variable fue
     * escapado alguna vez en cualquier parte del fichero. Es deliberadamente
     * conservador: parámetros sin asignación local, propiedades y .= no probado
     * se consideran no verificados.
     *
     * @param list<string> $visitadas
     */
    private function filtroLdapSeguro(string $expresion, string $contenido, int $offset, array $visitadas = [], ?array $rango = null): bool
    {
        $patronEscape = '/^\s*ldap_escape\s*\(\s*(?:[^,()]|\([^()]*\))*\s*,\s*(?:[^,()]|\([^()]*\))*\s*,\s*[^)]*\bLDAP_ESCAPE_FILTER\b[^)]*\)\s*$/i';
        if (preg_match($patronEscape, $expresion)) return true;
        $patronEscape = '/\bldap_escape\s*\(\s*(?:[^,()]|\([^()]*\))*\s*,\s*(?:[^,()]|\([^()]*\))*\s*,\s*[^)]*\bLDAP_ESCAPE_FILTER\b[^)]*\)/i';
        $expresion = preg_replace($patronEscape, '', $expresion) ?? $expresion;

        if (preg_match('/\$this\s*->\s*[A-Za-z_][A-Za-z0-9_]*/', $expresion)) {
            return false;
        }
        if (!preg_match_all('/\$([A-Za-z_][A-Za-z0-9_]*)/', $expresion, $variables)) {
            return true;
        }

        foreach (array_unique($variables[1]) as $nombre) {
            if ($nombre === 'this' || in_array($nombre, $visitadas, true) || count($visitadas) >= 8) {
                return false;
            }
            $patronAsignacion = '/\$' . preg_quote($nombre, '/') . '\s*(\.=|(?<![=!<>])=(?!=))\s*(.*?);/is';
            if (!preg_match_all($patronAsignacion, $contenido, $asignaciones, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
                return false; // parámetro de método u origen desconocido
            }
            $validas = [];
            foreach ($asignaciones as $asignacion) {
                if ($asignacion[0][1] < $rango[0]) continue;
                if ($asignacion[0][1] >= $offset || $asignacion[0][1] > $rango[1]) break;
                $validas[] = $asignacion;
            }
            // Se toma la última asignación completa y se comprueba cada append
            // posterior. Así se acepta .= con valores ya escapados, pero no un
            // append crudo ni una cadena inicial sin asignación demostrable.
            $inicio = -1;
            foreach ($validas as $i => $asignacion) {
                if ($asignacion[1][0] === '=') $inicio = $i;
            }
            if ($inicio < 0) return false;
            for ($i = $inicio, $n = count($validas); $i < $n; $i++) {
                $asignacion = $validas[$i];
                if (!$this->filtroLdapSeguro(
                    trim($asignacion[2][0]),
                    $contenido,
                    $asignacion[0][1],
                    [...$visitadas, $nombre],
                    $rango
                )) {
                    return false;
                }
            }
        }
        return true;
    }

    private function revisarTransporteLdap(string $fichero, string $contenido): void
    {
        // Cada handle tiene su propio puerto, host y negociación TLS. No se
        // permite que StartTLS de una conexión silencie otra conexión distinta.
        $patron = '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*ldap_connect\s*\(\s*([^,]+?)(?:,\s*((?:[^()]|\([^()]*\))*))?\)\s*;/is';
        if (!preg_match_all($patron, $contenido, $conexiones, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return;
        }

        $envRutas = $this->proyecto->esCake() ? ['config/.env', '.env'] : ['.env'];
        $env = [];
        foreach ($envRutas as $ruta) {
            $valores = $this->leerEnv($ruta);
            if ($valores !== null) $env = array_replace($env, $valores);
        }

        $servicios = $this->proyecto->esLaravel() ? ($this->proyecto->leer('config/services.php') ?? '') : '';
        $puertoConfig = null;
        if (preg_match('/[\'"]port[\'"]\s*=>\s*env\s*\(\s*[\'"]LDAP_PORT[\'"]\s*,\s*(\d+)\s*\)/i', $servicios, $m)) {
            $puertoConfig = (int) $m[1];
        }

        foreach ($conexiones as $conexion) {
            $handle = $conexion[1][0];
            $host = trim($conexion[2][0]);
            $puertoExpr = trim($conexion[3][0] ?? '');
            $puerto = null;

            if (preg_match('/^\d+$/', $puertoExpr)) {
                $puerto = (int) $puertoExpr;
            } elseif (preg_match('/(?:LDAP_PORT|ldapPort|ldap\.port)/i', $puertoExpr)) {
                $puerto = isset($env['LDAP_PORT']) ? (int) $env['LDAP_PORT']['valor'] : $puertoConfig;
            } elseif (preg_match('/config\s*\(\s*[\'"]services\.ldap\.port[\'"]\s*\)/i', $puertoExpr)) {
                $puerto = isset($env['LDAP_PORT']) ? (int) $env['LDAP_PORT']['valor'] : $puertoConfig;
            } elseif (preg_match('/env\s*\(\s*[\'"]LDAP_PORT[\'"]\s*,\s*(\d+)\s*\)/i', $puertoExpr, $m)) {
                $puerto = isset($env['LDAP_PORT']) ? (int) $env['LDAP_PORT']['valor'] : (int) $m[1];
            }

            // ldap_connect() sin puerto utiliza el puerto LDAP estándar.
            if ($puertoExpr === '') $puerto = 389;
            if ($puerto !== 389) continue;

            $ldaps = preg_match('/^\s*[\'"]ldaps:\/\//i', $host) === 1;
            if (isset($env['LDAP_HOST']) && str_starts_with(strtolower($env['LDAP_HOST']['valor']), 'ldaps://')) {
                $ldaps = true;
            }
            $startTls = $this->ldapTlsAntesDelPrimerUso($contenido, $handle, $conexion[0][1]);
            if ($ldaps || $startTls) continue;

            $offset = $conexion[0][1];
            $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
            $this->reportar(
                Severidad::MEDIA,
                $fichero,
                $linea,
                "La conexión LDAP asociada a \${$handle} utiliza el puerto 389 y no se aprecia StartTLS sobre ese mismo handle ni un host LDAPS. Las credenciales podrían viajar sin cifrar.",
                'Usa LDAPS o negocia StartTLS sobre el handle de esta conexión y valida el certificado del servidor. Confirma la configuración efectiva del despliegue.',
                null,
                Certeza::POTENCIAL,
                TipoHallazgo::RIESGO_CONFIGURACION
            );
        }
    }

    /**
     * Solo considera TLS garantizado cuando la negociación aparece antes del
     * primer bind/búsqueda en la misma secuencia ejecutable. Un ldap_start_tls()
     * dentro de un if opcional no protege un bind posterior fuera de esa rama.
     */
    private function ldapTlsAntesDelPrimerUso(string $contenido, string $handle, int $offsetConexion): bool
    {
        try {
            $ast = (new \\PhpParser\\ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
            if ($ast === null) return false;
            $tipos = [
                \\PhpParser\\Node\\Stmt\\ClassMethod::class,
                \\PhpParser\\Node\\Stmt\\Function_::class,
                \\PhpParser\\Node\\Expr\\Closure::class,
                \\PhpParser\\Node\\Expr\\ArrowFunction::class,
            ];
            $candidatos = (new \\PhpParser\\NodeFinder())->find($ast, static function ($n) use ($tipos, $offsetConexion): bool {
                foreach ($tipos as $tipo) {
                    if ($n instanceof $tipo && $n->getStartFilePos() <= $offsetConexion && $n->getEndFilePos() >= $offsetConexion) return true;
                }
                return false;
            });
            if ($candidatos === []) return false;
            usort($candidatos, static fn ($a, $b) =>
                ($a->getEndFilePos() - $a->getStartFilePos()) <=> ($b->getEndFilePos() - $b->getStartFilePos())
            );
            $scope = $candidatos[0];
            if ($scope instanceof \\PhpParser\\Node\\Expr\\ArrowFunction) return false;
            [$hayUso, $seguro] = $this->analizarSecuenciaTls($scope->stmts ?? [], $handle, $contenido);
            return $hayUso && $seguro;
        } catch (\\Throwable) {
            return false;
        }
    }

    /** @return array{bool, bool} [hay bind/search, todos protegidos] */
    private function analizarSecuenciaTls(array $sentencias, string $handle, string $contenido, bool $tls = false): array
    {
        foreach ($sentencias as $sentencia) {
            $inicio = $sentencia->getStartFilePos();
            $fin = $sentencia->getEndFilePos();
            if ($inicio < 0 || $fin < $inicio) continue;
            $texto = substr($contenido, $inicio, $fin - $inicio + 1);

            if ($this->esLlamadaLdapDirecta($sentencia, 'ldap_start_tls', $handle, $texto)) {
                $tls = true;
                continue;
            }
            if ($this->esLlamadaLdapDirecta($sentencia, 'ldap_bind', $handle, $texto)
                || $this->esLlamadaLdapDirecta($sentencia, 'ldap_search', $handle, $texto)) {
                return [true, $tls];
            }

            // Las ramas se evalúan con el estado TLS previo. No se propaga al
            // flujo exterior una negociación que solo puede ejecutarse a veces.
            foreach ($sentencia->getSubNodeNames() as $nombre) {
                $subnodo = $sentencia->$nombre;
                if ($subnodo instanceof \\PhpParser\\Node\\Expr\\Closure
                    || $subnodo instanceof \\PhpParser\\Node\\Expr\\ArrowFunction
                    || $subnodo instanceof \\PhpParser\\Node\\Stmt\\Function_
                    || $subnodo instanceof \\PhpParser\\Node\\Stmt\\ClassLike) continue;
                if (is_array($subnodo)) {
                    $hijos = array_values(array_filter($subnodo, static fn ($n) => $n instanceof \\PhpParser\\Node\\Stmt));
                    if ($hijos === []) continue;
                    [$hayUso, $seguro] = $this->analizarSecuenciaTls($hijos, $handle, $contenido, $tls);
                    if ($hayUso && !$seguro) return [true, false];
                } elseif ($subnodo instanceof \\PhpParser\\Node\\Stmt) {
                    [$hayUso, $seguro] = $this->analizarSecuenciaTls([$subnodo], $handle, $contenido, $tls);
                    if ($hayUso && !$seguro) return [true, false];
                }
            }
        }
        return [false, $tls];
    }

    private function esLlamadaLdapDirecta(\\PhpParser\\Node\\Stmt $sentencia, string $funcion, string $handle, string $texto): bool
    {
        if (!$sentencia instanceof \\PhpParser\\Node\\Stmt\\Expression
            && !$sentencia instanceof \\PhpParser\\Node\\Stmt\\Return_) return false;
        return preg_match(
            '/\\b' . preg_quote($funcion, '/') . '\\s*\\(\\s*\\    {
        if (!$this->proyecto->esCake()) return;
        $env = $this->leerEnv('config/.env');
        if ($env === null || !isset($env['LDAP_BYPASS_USERS'])) return;

        $fichero = 'src/Controller/Admin/UsersController.php';
        $contenido = $this->proyecto->leer($fichero) ?? '';
        // La lectura de LDAP_BYPASS_USERS no demuestra un bypass. Se inspecciona
        // cada rama y se descartan las acciones que ya identificaron al usuario.
        if (!preg_match_all('/if\s*\([^)]*(?:LDAP_BYPASS_USERS|\$bypass)[^)]*\)\s*\{([^{}]*)\}/is', $contenido, $ramas, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return;
        }

        foreach ($ramas as $rama) {
            $cuerpo = $rama[1][0];
            if (!preg_match('/Auth\s*->\s*setUser\s*\(/i', $cuerpo)
                || preg_match('/Auth\s*->\s*(?:identify|setConfig)\s*\(|ldap_bind\s*\(|password_verify\s*\(/i', $cuerpo)) {
                continue;
            }

            $offset = $rama[0][1];
            try {
                $ast = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
                $tipos = [
                    \PhpParser\Node\Stmt\ClassMethod::class,
                    \PhpParser\Node\Stmt\Function_::class,
                    \PhpParser\Node\Expr\Closure::class,
                ];
                $metodos = $ast === null ? [] : (new \PhpParser\NodeFinder())->find($ast, static function ($n) use ($tipos, $offset): bool {
                    foreach ($tipos as $tipo) {
                        if ($n instanceof $tipo && $n->getStartFilePos() <= $offset && $n->getEndFilePos() >= $offset) return true;
                    }
                    return false;
                });
                if ($metodos !== []) {
                    usort($metodos, static fn ($x, $y) =>
                        ($x->getEndFilePos() - $x->getStartFilePos()) <=> ($y->getEndFilePos() - $y->getStartFilePos())
                    );
                    $inicioMetodo = $metodos[0]->getStartFilePos();
                    $prefijo = substr($contenido, $inicioMetodo, $offset - $inicioMetodo);
                    if (preg_match('/Auth\s*->\s*identify\s*\(|ldap_bind\s*\(|password_verify\s*\(/i', $prefijo)) {
                        continue;
                    }
                }
            } catch (\Throwable) {
                // Si no se puede analizar el método, se conserva el aviso potencial.
            }

            $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
            $this->reportar(
                Severidad::CRITICA,
                $fichero,
                $linea,
                'Una rama condicionada por LDAP_BYPASS_USERS crea una sesión mediante Auth->setUser() sin evidencia de validación previa de contraseña en esa acción.',
                'Elimina el bypass de producción. Cualquier cuenta de prueba debe estar aislada por entorno y nunca debe crear una sesión autenticada sin validar una credencial.',
                'LDAP_BYPASS_USERS',
                Certeza::PROBABLE
            );
        }
    }

    private function revisarRegeneracionSesion(): void
    {
        if (!$this->proyecto->esLaravel()) return;
        $fichero = 'app/Http/Controllers/Auth/AuthController.php';
        $contenido = $this->proyecto->leer($fichero);
        if ($contenido === null) return;

        try {
            $ast = (new \\PhpParser\\ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
        } catch (\\Throwable) {
            return;
        }
        if ($ast === null) return;

        foreach ((new \\PhpParser\\NodeFinder())->findInstanceOf($ast, \\PhpParser\\Node\\Stmt\\ClassMethod::class) as $metodo) {
            if ($metodo->stmts === null) continue;
            $posLogin = $this->loginSinRegeneracionEnSecuencia($metodo->stmts, $contenido);
            if ($posLogin === null) continue;

            $linea = substr_count(substr($contenido, 0, $posLogin), "\\n") + 1;
            $this->reportar(
                Severidad::MEDIA, $fichero, $linea,
                "El método '{$metodo->name->toString()}' llama a Auth::login() sin una regeneración incondicional posterior en la misma secuencia de ejecución. Una llamada dentro de una rama opcional no garantiza la rotación del identificador de sesión.",
                'Regenera la sesión en una instrucción que se ejecute necesariamente después de Auth::login(): $request->session()->regenerate(). No basta con situar regenerate() en una rama condicional que puede no ejecutarse.',
                null, Certeza::POTENCIAL, TipoHallazgo::RIESGO_CONFIGURACION
            );
        }
    }

    /**
     * Busca un login sin una regeneración incondicional posterior dentro de
     * la misma secuencia de sentencias. No acepta regenerate() dentro de un
     * if/loop/closure posterior, porque esa rama puede no ejecutarse.
     *
     * @param list<\\PhpParser\\Node\\Stmt> $sentencias
     */
    private function loginSinRegeneracionEnSecuencia(array $sentencias, string $contenido): ?int
    {
        foreach ($sentencias as $indice => $sentencia) {
            $inicio = $sentencia->getStartFilePos();
            $fin = $sentencia->getEndFilePos();
            if ($inicio < 0 || $fin < $inicio) continue;
            $fragmento = substr($contenido, $inicio, $fin - $inicio + 1);

            if (preg_match('/\\bAuth\\s*::\\s*login\\s*\\(/i', $fragmento, $login, PREG_OFFSET_CAPTURE)) {
                $regenerada = false;
                for ($siguiente = $indice + 1, $total = count($sentencias); $siguiente < $total; $siguiente++) {
                    $posterior = $sentencias[$siguiente];
                    if ($posterior instanceof \\PhpParser\\Node\\Stmt\\Return_
                        || $posterior instanceof \\PhpParser\\Node\\Stmt\\Throw_) {
                        break;
                    }
                    if ($this->esRegeneracionSesionDirecta($posterior, $contenido)) {
                        $regenerada = true;
                        break;
                    }
                }
                if (!$regenerada) {
                    $posicion = $inicio + $login[0][1];
                    return $posicion;
                }
                // Si la secuencia exterior garantiza la regeneración tras este
                // bloque, no hace falta volver a evaluar el login anidado.
                continue;
            }

            // Revisar ramas y bloques internos. Se excluyen funciones/closures
            // anidadas: su ejecución no forma parte del flujo del método actual.
            foreach ($sentencia->getSubNodeNames() as $nombre) {
                $subnodo = $sentencia->$nombre;
                if ($subnodo instanceof \\PhpParser\\Node\\Expr\\Closure
                    || $subnodo instanceof \\PhpParser\\Node\\Expr\\ArrowFunction
                    || $subnodo instanceof \\PhpParser\\Node\\Stmt\\Function_
                    || $subnodo instanceof \\PhpParser\\Node\\Stmt\\ClassLike) {
                    continue;
                }
                if (is_array($subnodo)) {
                    $hijo = array_values(array_filter($subnodo, static fn ($n) => $n instanceof \\PhpParser\\Node\\Stmt));
                    if ($hijo !== []) {
                        $posicion = $this->loginSinRegeneracionEnSecuencia($hijo, $contenido);
                        if ($posicion !== null) return $posicion;
                    }
                } elseif ($subnodo instanceof \\PhpParser\\Node\\Stmt) {
                    $posicion = $this->loginSinRegeneracionEnSecuencia([$subnodo], $contenido);
                    if ($posicion !== null) return $posicion;
                }
            }
        }
        return null;
    }

    private function esRegeneracionSesionDirecta(\\PhpParser\\Node\\Stmt $sentencia, string $contenido): bool
    {
        if (!$sentencia instanceof \\PhpParser\\Node\\Stmt\\Expression) return false;
        $inicio = $sentencia->getStartFilePos();
        $fin = $sentencia->getEndFilePos();
        if ($inicio < 0 || $fin < $inicio) return false;
        $texto = substr($contenido, $inicio, $fin - $inicio + 1);
        return preg_match(
            '/^\\s*(?:(?:\\$[A-Za-z_]\\w*|request\\s*\\(\\s*\\))\\s*->\\s*session\\s*\\(\\s*\\)|session\\s*\\(\\s*\\))\\s*->\\s*regenerate\\s*\\(\\s*\\)\\s*;\\s*$/i',
            $texto
        ) === 1;
    }

    private function revisarEnvDistribuido(): void
    {
        $rutas = $this->proyecto->esCake() ? ['config/.env', '.env'] : ['.env'];
        $claves = 'APP_KEY|APP_SECRET|SECURITY_SALT|DB_PASSWORD|LDAP_PASSWORD|API_KEY_[A-Z0-9_]+|MAIL_PASSWORD|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|STRIPE_SECRET_KEY|SMTP_PASSWORD|SMTP_PASS|MAILER_DSN|DATABASE_URL|REDIS_PASSWORD|SENTRY_AUTH_TOKEN|GITHUB_TOKEN|PRIVATE_KEY';
        foreach ($rutas as $ruta) {
            if (!$this->proyecto->existe($ruta) || !$this->estaVersionado($ruta)) continue;
            $contenido = $this->proyecto->leer($ruta) ?? '';
            if (!preg_match('/^\s*(?:export\s+)?(?:' . $claves . ')\s*=/mi', $contenido, $m, PREG_OFFSET_CAPTURE)) {
                continue;
            }
            $linea = substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
            $this->reportar(
                Severidad::ALTA, $ruta, $linea,
                'Se ha encontrado un fichero .env versionado con variables sensibles. Sus credenciales quedan expuestas a quienes puedan acceder al repositorio.',
                'Retira el fichero del control de versiones, invalida y rota todas las credenciales afectadas y distribuye solo un .env.example sin valores secretos.',
                '.env versionado con variables sensibles', Certeza::PROBABLE, TipoHallazgo::RIESGO_CONFIGURACION
            );
            break;
        }
    }

    /** Comprueba el índice Git; la mera presencia local de .env no prueba distribución. */
    private function estaVersionado(string $relativa): bool
    {
        if (!function_exists('proc_open')) return false;
        $proceso = @proc_open(
            ['git', '-C', $this->proyecto->ruta, 'ls-files', '--error-unmatch', '--', $relativa],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proceso)) return false;
        fclose($pipes[0]);
        stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        stream_get_contents($pipes[2]);
        fclose($pipes[2]);
        return proc_close($proceso) === 0;
    }

}
 . preg_quote($handle, '/') . '\\s*[,)]/i',
            $texto
        ) === 1;
    }

    private function revisarBypassCake(): void
    {
        if (!$this->proyecto->esCake()) return;
        $env = $this->leerEnv('config/.env');
        if ($env === null || !isset($env['LDAP_BYPASS_USERS'])) return;

        $fichero = 'src/Controller/Admin/UsersController.php';
        $contenido = $this->proyecto->leer($fichero) ?? '';
        // La lectura de LDAP_BYPASS_USERS no demuestra un bypass. Se inspecciona
        // cada rama y se descartan las acciones que ya identificaron al usuario.
        if (!preg_match_all('/if\s*\([^)]*(?:LDAP_BYPASS_USERS|\$bypass)[^)]*\)\s*\{([^{}]*)\}/is', $contenido, $ramas, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            return;
        }

        foreach ($ramas as $rama) {
            $cuerpo = $rama[1][0];
            if (!preg_match('/Auth\s*->\s*setUser\s*\(/i', $cuerpo)
                || preg_match('/Auth\s*->\s*(?:identify|setConfig)\s*\(|ldap_bind\s*\(|password_verify\s*\(/i', $cuerpo)) {
                continue;
            }

            $offset = $rama[0][1];
            try {
                $ast = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
                $tipos = [
                    \PhpParser\Node\Stmt\ClassMethod::class,
                    \PhpParser\Node\Stmt\Function_::class,
                    \PhpParser\Node\Expr\Closure::class,
                ];
                $metodos = $ast === null ? [] : (new \PhpParser\NodeFinder())->find($ast, static function ($n) use ($tipos, $offset): bool {
                    foreach ($tipos as $tipo) {
                        if ($n instanceof $tipo && $n->getStartFilePos() <= $offset && $n->getEndFilePos() >= $offset) return true;
                    }
                    return false;
                });
                if ($metodos !== []) {
                    usort($metodos, static fn ($x, $y) =>
                        ($x->getEndFilePos() - $x->getStartFilePos()) <=> ($y->getEndFilePos() - $y->getStartFilePos())
                    );
                    $inicioMetodo = $metodos[0]->getStartFilePos();
                    $prefijo = substr($contenido, $inicioMetodo, $offset - $inicioMetodo);
                    if (preg_match('/Auth\s*->\s*identify\s*\(|ldap_bind\s*\(|password_verify\s*\(/i', $prefijo)) {
                        continue;
                    }
                }
            } catch (\Throwable) {
                // Si no se puede analizar el método, se conserva el aviso potencial.
            }

            $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
            $this->reportar(
                Severidad::CRITICA,
                $fichero,
                $linea,
                'Una rama condicionada por LDAP_BYPASS_USERS crea una sesión mediante Auth->setUser() sin evidencia de validación previa de contraseña en esa acción.',
                'Elimina el bypass de producción. Cualquier cuenta de prueba debe estar aislada por entorno y nunca debe crear una sesión autenticada sin validar una credencial.',
                'LDAP_BYPASS_USERS',
                Certeza::PROBABLE
            );
        }
    }

    private function revisarRegeneracionSesion(): void
    {
        if (!$this->proyecto->esLaravel()) return;
        $fichero = 'app/Http/Controllers/Auth/AuthController.php';
        $contenido = $this->proyecto->leer($fichero);
        if ($contenido === null) return;

        try {
            $ast = (new \\PhpParser\\ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
        } catch (\\Throwable) {
            return;
        }
        if ($ast === null) return;

        foreach ((new \\PhpParser\\NodeFinder())->findInstanceOf($ast, \\PhpParser\\Node\\Stmt\\ClassMethod::class) as $metodo) {
            if ($metodo->stmts === null) continue;
            $posLogin = $this->loginSinRegeneracionEnSecuencia($metodo->stmts, $contenido);
            if ($posLogin === null) continue;

            $linea = substr_count(substr($contenido, 0, $posLogin), "\\n") + 1;
            $this->reportar(
                Severidad::MEDIA, $fichero, $linea,
                "El método '{$metodo->name->toString()}' llama a Auth::login() sin una regeneración incondicional posterior en la misma secuencia de ejecución. Una llamada dentro de una rama opcional no garantiza la rotación del identificador de sesión.",
                'Regenera la sesión en una instrucción que se ejecute necesariamente después de Auth::login(): $request->session()->regenerate(). No basta con situar regenerate() en una rama condicional que puede no ejecutarse.',
                null, Certeza::POTENCIAL, TipoHallazgo::RIESGO_CONFIGURACION
            );
        }
    }

    /**
     * Busca un login sin una regeneración incondicional posterior dentro de
     * la misma secuencia de sentencias. No acepta regenerate() dentro de un
     * if/loop/closure posterior, porque esa rama puede no ejecutarse.
     *
     * @param list<\\PhpParser\\Node\\Stmt> $sentencias
     */
    private function loginSinRegeneracionEnSecuencia(array $sentencias, string $contenido): ?int
    {
        foreach ($sentencias as $indice => $sentencia) {
            $inicio = $sentencia->getStartFilePos();
            $fin = $sentencia->getEndFilePos();
            if ($inicio < 0 || $fin < $inicio) continue;
            $fragmento = substr($contenido, $inicio, $fin - $inicio + 1);

            if (preg_match('/\\bAuth\\s*::\\s*login\\s*\\(/i', $fragmento, $login, PREG_OFFSET_CAPTURE)) {
                $regenerada = false;
                for ($siguiente = $indice + 1, $total = count($sentencias); $siguiente < $total; $siguiente++) {
                    $posterior = $sentencias[$siguiente];
                    if ($posterior instanceof \\PhpParser\\Node\\Stmt\\Return_
                        || $posterior instanceof \\PhpParser\\Node\\Stmt\\Throw_) {
                        break;
                    }
                    if ($this->esRegeneracionSesionDirecta($posterior, $contenido)) {
                        $regenerada = true;
                        break;
                    }
                }
                if (!$regenerada) {
                    $posicion = $inicio + $login[0][1];
                    return $posicion;
                }
                // Si la secuencia exterior garantiza la regeneración tras este
                // bloque, no hace falta volver a evaluar el login anidado.
                continue;
            }

            // Revisar ramas y bloques internos. Se excluyen funciones/closures
            // anidadas: su ejecución no forma parte del flujo del método actual.
            foreach ($sentencia->getSubNodeNames() as $nombre) {
                $subnodo = $sentencia->$nombre;
                if ($subnodo instanceof \\PhpParser\\Node\\Expr\\Closure
                    || $subnodo instanceof \\PhpParser\\Node\\Expr\\ArrowFunction
                    || $subnodo instanceof \\PhpParser\\Node\\Stmt\\Function_
                    || $subnodo instanceof \\PhpParser\\Node\\Stmt\\ClassLike) {
                    continue;
                }
                if (is_array($subnodo)) {
                    $hijo = array_values(array_filter($subnodo, static fn ($n) => $n instanceof \\PhpParser\\Node\\Stmt));
                    if ($hijo !== []) {
                        $posicion = $this->loginSinRegeneracionEnSecuencia($hijo, $contenido);
                        if ($posicion !== null) return $posicion;
                    }
                } elseif ($subnodo instanceof \\PhpParser\\Node\\Stmt) {
                    $posicion = $this->loginSinRegeneracionEnSecuencia([$subnodo], $contenido);
                    if ($posicion !== null) return $posicion;
                }
            }
        }
        return null;
    }

    private function esRegeneracionSesionDirecta(\\PhpParser\\Node\\Stmt $sentencia, string $contenido): bool
    {
        if (!$sentencia instanceof \\PhpParser\\Node\\Stmt\\Expression) return false;
        $inicio = $sentencia->getStartFilePos();
        $fin = $sentencia->getEndFilePos();
        if ($inicio < 0 || $fin < $inicio) return false;
        $texto = substr($contenido, $inicio, $fin - $inicio + 1);
        return preg_match(
            '/^\\s*(?:(?:\\$[A-Za-z_]\\w*|request\\s*\\(\\s*\\))\\s*->\\s*session\\s*\\(\\s*\\)|session\\s*\\(\\s*\\))\\s*->\\s*regenerate\\s*\\(\\s*\\)\\s*;\\s*$/i',
            $texto
        ) === 1;
    }

    private function revisarEnvDistribuido(): void
    {
        $rutas = $this->proyecto->esCake() ? ['config/.env', '.env'] : ['.env'];
        $claves = 'APP_KEY|APP_SECRET|SECURITY_SALT|DB_PASSWORD|LDAP_PASSWORD|API_KEY_[A-Z0-9_]+|MAIL_PASSWORD|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|STRIPE_SECRET_KEY|SMTP_PASSWORD|SMTP_PASS|MAILER_DSN|DATABASE_URL|REDIS_PASSWORD|SENTRY_AUTH_TOKEN|GITHUB_TOKEN|PRIVATE_KEY';
        foreach ($rutas as $ruta) {
            if (!$this->proyecto->existe($ruta) || !$this->estaVersionado($ruta)) continue;
            $contenido = $this->proyecto->leer($ruta) ?? '';
            if (!preg_match('/^\s*(?:export\s+)?(?:' . $claves . ')\s*=/mi', $contenido, $m, PREG_OFFSET_CAPTURE)) {
                continue;
            }
            $linea = substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
            $this->reportar(
                Severidad::ALTA, $ruta, $linea,
                'Se ha encontrado un fichero .env versionado con variables sensibles. Sus credenciales quedan expuestas a quienes puedan acceder al repositorio.',
                'Retira el fichero del control de versiones, invalida y rota todas las credenciales afectadas y distribuye solo un .env.example sin valores secretos.',
                '.env versionado con variables sensibles', Certeza::PROBABLE, TipoHallazgo::RIESGO_CONFIGURACION
            );
            break;
        }
    }

    /** Comprueba el índice Git; la mera presencia local de .env no prueba distribución. */
    private function estaVersionado(string $relativa): bool
    {
        if (!function_exists('proc_open')) return false;
        $proceso = @proc_open(
            ['git', '-C', $this->proyecto->ruta, 'ls-files', '--error-unmatch', '--', $relativa],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proceso)) return false;
        fclose($pipes[0]);
        stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        stream_get_contents($pipes[2]);
        fclose($pipes[2]);
        return proc_close($proceso) === 0;
    }

}
