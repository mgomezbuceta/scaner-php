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
        $candidatos = [
            'app/Services/LdapAuthService.php',
            'src/Controller/Admin/UsersController.php',
            'src/Controller/UsersController.php',
        ];
        foreach ($candidatos as $fichero) {
            $contenido = $this->proyecto->leer($fichero);
            if ($contenido === null) {
                continue;
            }

            $this->revisarFiltroLdap($fichero, $contenido);
            $this->revisarTransporteLdap($fichero, $contenido);
        }
    }

    /**
     * Sigue el tercer argumento de ldap_search() cuando el filtro se construye
     * previamente en una variable. No basta con buscar ldap_escape() en el
     * fichero: debe ser el valor escapado el que llegue al filtro.
     */
    private function revisarFiltroLdap(string $fichero, string $contenido): void
    {
        if (!preg_match_all('/\bldap_search\s*\(\s*[^,]+,\s*(?:\'[^\']*\'|"[^"]*"|[^,]+),\s*(.*?)\)\s*;/is', $contenido, $llamadas, PREG_OFFSET_CAPTURE)) {
            return;
        }

        $escapadas = [];
        if (preg_match_all(
            '/\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*ldap_escape\s*\(\s*\$([A-Za-z_][A-Za-z0-9_]*)\s*,[^;]*?LDAP_ESCAPE_FILTER\s*\)/is',
            $contenido,
            $asignaciones,
            PREG_SET_ORDER
        )) {
            foreach ($asignaciones as $asignacion) {
                $escapadas[$asignacion[1]] = true;
                if ($asignacion[1] === $asignacion[2]) {
                    $escapadas[$asignacion[2]] = true;
                }
            }
        }

        foreach ($llamadas[1] as $indice => [$argumentoFiltro, $offset]) {
            $expresion = trim($argumentoFiltro);
            if (preg_match('/^\$([A-Za-z_][A-Za-z0-9_]*)$/', $expresion, $variableFiltro)) {
                $nombreFiltro = $variableFiltro[1];
                $patronAsignacion = '/\$' . preg_quote($nombreFiltro, '/') . '\s*=\s*(.*?);/is';
                if (!preg_match_all(
                    $patronAsignacion,
                    $contenido,
                    $asignacionesFiltro,
                    PREG_SET_ORDER | PREG_OFFSET_CAPTURE
                )) {
                    continue;
                }
                $expresionAsignada = null;
                foreach ($asignacionesFiltro as $asignacionFiltro) {
                    if ($asignacionFiltro[0][1] >= $offset) {
                        break;
                    }
                    $expresionAsignada = $asignacionFiltro[1][0];
                }
                if ($expresionAsignada === null) {
                    continue;
                }
                $expresion = trim($expresionAsignada);
            }

            // ldap_escape() aplicado directamente a todo el argumento sí protege el filtro.
            if (preg_match('/^\s*ldap_escape\s*\(.*LDAP_ESCAPE_FILTER.*\)\s*$/is', $expresion)) {
                continue;
            }

            $expresionSinEscapes = preg_replace('/ldap_escape\s*\([^)]*LDAP_ESCAPE_FILTER[^)]*\)/is', '', $expresion) ?? $expresion;
            if (!preg_match_all('/\$([A-Za-z_][A-Za-z0-9_]*)/', $expresionSinEscapes, $variables)) {
                continue;
            }

            $dinamicas = array_values(array_unique(array_filter(
                $variables[1],
                static fn (string $nombre): bool => $nombre !== 'this'
            )));
            if ($dinamicas === []) {
                continue;
            }

            $sinEscapar = array_values(array_filter(
                $dinamicas,
                static fn (string $nombre): bool => !isset($escapadas[$nombre])
            ));
            if ($sinEscapar === []) {
                continue;
            }

            $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
            $this->reportar(
                Severidad::ALTA,
                $fichero,
                $linea,
                'El filtro entregado a ldap_search() incorpora valores dinámicos sin evidencia de ldap_escape(..., LDAP_ESCAPE_FILTER). Si alguno procede de la petición, puede permitir LDAP filter injection.',
                'Escapa cada valor externo con ldap_escape($valor, \'\', LDAP_ESCAPE_FILTER) y utiliza en el filtro la variable escapada, no la original.',
                null,
                Certeza::PROBABLE
            );
        }
    }

    /**
     * Reconoce el puerto 389 tanto literal como obtenido de LDAP_PORT mediante
     * env()/config(). Si el valor efectivo no se puede determinar, no afirma
     * que la conexión sea insegura.
     */
    private function revisarTransporteLdap(string $fichero, string $contenido): void
    {
        $conexion = null;
        if (preg_match(
            '/\bldap_connect\s*\(\s*[^,]+,\s*(?:389\b|intval\s*\(\s*\$[A-Za-z_][A-Za-z0-9_]*(?:->\w+)?\s*\)|\$[A-Za-z_][A-Za-z0-9_]*(?:->\w+)?)\s*\)/is',
            $contenido,
            $m,
            PREG_OFFSET_CAPTURE
        )) {
            $conexion = $m[0][0];
            $offset = $m[0][1];
        } else {
            return;
        }

        $puertoInseguro = preg_match('/,\s*389\s*\)/i', $conexion) === 1;
        $hostLdaps = false;
        $rutasEnv = $this->proyecto->esCake() ? ['config/.env', '.env'] : ['.env'];
        foreach ($rutasEnv as $rutaEnv) {
            $env = $this->leerEnv($rutaEnv);
            if ($env === null) {
                continue;
            }
            if (isset($env['LDAP_PORT']) && (int) $env['LDAP_PORT']['valor'] === 389) {
                $puertoInseguro = true;
            }
            if (isset($env['LDAP_HOST']) && str_starts_with(strtolower($env['LDAP_HOST']['valor']), 'ldaps://')) {
                $hostLdaps = true;
            }
        }

        if ($this->proyecto->esLaravel()) {
            $servicios = $this->proyecto->leer('config/services.php') ?? '';
            if (!$puertoInseguro && preg_match('/[\'"]port[\'"]\s*=>\s*env\s*\(\s*[\'"]LDAP_PORT[\'"]\s*,\s*389\s*\)/i', $servicios)) {
                $puertoInseguro = true;
            }
        }

        if (!$puertoInseguro || $hostLdaps
            || preg_match('/\bldap_start_tls\s*\(/i', $contenido)
            || preg_match('/ldaps:\/\//i', $contenido)) {
            return;
        }

        $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
        $this->reportar(
            Severidad::MEDIA,
            $fichero,
            $linea,
            'La conexión LDAP utiliza el puerto 389 según LDAP_PORT/configuración y no se aprecia StartTLS ni LDAPS en el fichero. Las credenciales podrían viajar sin cifrar.',
            'Usa LDAPS o negocia StartTLS y valida el certificado del servidor. Confirma también la configuración efectiva del despliegue.',
            null,
            Certeza::POTENCIAL,
            TipoHallazgo::RIESGO_CONFIGURACION
        );
    }

    private function revisarBypassCake(): void
    {
        if (!$this->proyecto->esCake()) return;
        $env = $this->leerEnv('config/.env');
        if ($env === null || !isset($env['LDAP_BYPASS_USERS'])) return;

        $fichero = 'src/Controller/Admin/UsersController.php';
        $contenido = $this->proyecto->leer($fichero) ?? '';
        if (!preg_match('/LDAP_BYPASS_USERS/', $contenido)
            || !preg_match('/Auth->setUser\s*\(/', $contenido)
            || !preg_match('/Auth->identify\s*\(/', $contenido)) {
            return;
        }

        $linea = $env['LDAP_BYPASS_USERS']['linea'];
        $this->reportar(
            Severidad::CRITICA, 'config/.env', $linea,
            'Existe una lista LDAP_BYPASS_USERS y el controlador combina esa vía con Auth->identify() y Auth->setUser(). Revisa que el fallo de identificación no termine autenticando al usuario por username sin validar su contraseña.',
            'Elimina el bypass de producción. Cualquier cuenta de prueba debe estar aislada por entorno y nunca debe crear una sesión autenticada sin validar una credencial.',
            'LDAP_BYPASS_USERS', Certeza::PROBABLE
        );
    }

    private function revisarRegeneracionSesion(): void
    {
        if (!$this->proyecto->esLaravel()) return;
        $fichero = 'app/Http/Controllers/Auth/AuthController.php';
        $contenido = $this->proyecto->leer($fichero);
        if ($contenido === null || !preg_match('/Auth::login\s*\(/', $contenido, $m, PREG_OFFSET_CAPTURE)) return;

        if (preg_match('/session\s*\(\s*\)\s*->\s*regenerate\s*\(/i', $contenido)
            || preg_match('/->\s*regenerate\s*\(/i', $contenido)) return;

        $linea = substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
        $this->reportar(
            Severidad::MEDIA, $fichero, $linea,
            'Se llama a Auth::login() sin detectar regeneración de la sesión en el controlador. Si ningún middleware posterior la regenera, puede existir riesgo de session fixation.',
            'Regenera la sesión inmediatamente después de autenticar: $request->session()->regenerate(). Comprueba que no exista ya una regeneración centralizada.',
            null, Certeza::POTENCIAL, TipoHallazgo::RIESGO_CONFIGURACION
        );
    }

    private function revisarEnvDistribuido(): void
    {
        $rutas = $this->proyecto->esCake()
            ? ['config/.env', '.env']
            : ['.env'];
        foreach ($rutas as $ruta) {
            if (!$this->proyecto->existe($ruta)) continue;
            $contenido = $this->proyecto->leer($ruta) ?? '';
            if (!preg_match('/^\s*(?:export\s+)?(?:APP_KEY|SECURITY_SALT|DB_PASSWORD|LDAP_PASSWORD|API_KEY_[A-Z0-9_]+|MAIL_PASSWORD)\s*=/mi', $contenido, $m, PREG_OFFSET_CAPTURE)) {
                continue;
            }
            $linea = substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
            $this->reportar(
                Severidad::ALTA, $ruta, $linea,
                'Se ha encontrado un fichero .env con variables sensibles dentro del árbol del proyecto. Su presencia en una copia distribuida o artefacto publicado puede exponer credenciales.',
                'No incluyas .env en ZIP, imágenes ni repositorios. Distribuye solo .env.example y rota los secretos si este fichero salió de un entorno controlado.',
                '.env con variables sensibles', Certeza::PROBABLE, TipoHallazgo::RIESGO_CONFIGURACION
            );
            break;
        }
    }
}
 . preg_quote($nombreFiltro, '/') . '\s*=\s*(.*?);/is',
                    $contenido,
                    $asignacionesFiltro,
                    PREG_SET_ORDER | PREG_OFFSET_CAPTURE
                )) {
                    continue;
                }
                $expresionAsignada = null;
                foreach ($asignacionesFiltro as $asignacionFiltro) {
                    if ($asignacionFiltro[0][1] >= $offset) {
                        break;
                    }
                    $expresionAsignada = $asignacionFiltro[1][0];
                }
                if ($expresionAsignada === null) {
                    continue;
                }
                $expresion = trim($expresionAsignada);
            }

            // ldap_escape() aplicado directamente a todo el argumento sí protege el filtro.
            if (preg_match('/^\s*ldap_escape\s*\(.*LDAP_ESCAPE_FILTER.*\)\s*$/is', $expresion)) {
                continue;
            }

            $expresionSinEscapes = preg_replace('/ldap_escape\s*\([^)]*LDAP_ESCAPE_FILTER[^)]*\)/is', '', $expresion) ?? $expresion;
            if (!preg_match_all('/\$([A-Za-z_][A-Za-z0-9_]*)/', $expresionSinEscapes, $variables)) {
                continue;
            }

            $dinamicas = array_values(array_unique(array_filter(
                $variables[1],
                static fn (string $nombre): bool => $nombre !== 'this'
            )));
            if ($dinamicas === []) {
                continue;
            }

            $sinEscapar = array_values(array_filter(
                $dinamicas,
                static fn (string $nombre): bool => !isset($escapadas[$nombre])
            ));
            if ($sinEscapar === []) {
                continue;
            }

            $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
            $this->reportar(
                Severidad::ALTA,
                $fichero,
                $linea,
                'El filtro entregado a ldap_search() incorpora valores dinámicos sin evidencia de ldap_escape(..., LDAP_ESCAPE_FILTER). Si alguno procede de la petición, puede permitir LDAP filter injection.',
                'Escapa cada valor externo con ldap_escape($valor, \'\', LDAP_ESCAPE_FILTER) y utiliza en el filtro la variable escapada, no la original.',
                null,
                Certeza::PROBABLE
            );
        }
    }

    /**
     * Reconoce el puerto 389 tanto literal como obtenido de LDAP_PORT mediante
     * env()/config(). Si el valor efectivo no se puede determinar, no afirma
     * que la conexión sea insegura.
     */
    private function revisarTransporteLdap(string $fichero, string $contenido): void
    {
        $conexion = null;
        if (preg_match(
            '/\bldap_connect\s*\(\s*[^,]+,\s*(?:389\b|intval\s*\(\s*\$[A-Za-z_][A-Za-z0-9_]*(?:->\w+)?\s*\)|\$[A-Za-z_][A-Za-z0-9_]*(?:->\w+)?)\s*\)/is',
            $contenido,
            $m,
            PREG_OFFSET_CAPTURE
        )) {
            $conexion = $m[0][0];
            $offset = $m[0][1];
        } else {
            return;
        }

        $puertoInseguro = preg_match('/,\s*389\s*\)/i', $conexion) === 1;
        $hostLdaps = false;
        $rutasEnv = $this->proyecto->esCake() ? ['config/.env', '.env'] : ['.env'];
        foreach ($rutasEnv as $rutaEnv) {
            $env = $this->leerEnv($rutaEnv);
            if ($env === null) {
                continue;
            }
            if (isset($env['LDAP_PORT']) && (int) $env['LDAP_PORT']['valor'] === 389) {
                $puertoInseguro = true;
            }
            if (isset($env['LDAP_HOST']) && str_starts_with(strtolower($env['LDAP_HOST']['valor']), 'ldaps://')) {
                $hostLdaps = true;
            }
        }

        if ($this->proyecto->esLaravel()) {
            $servicios = $this->proyecto->leer('config/services.php') ?? '';
            if (!$puertoInseguro && preg_match('/[\'"]port[\'"]\s*=>\s*env\s*\(\s*[\'"]LDAP_PORT[\'"]\s*,\s*389\s*\)/i', $servicios)) {
                $puertoInseguro = true;
            }
        }

        if (!$puertoInseguro || $hostLdaps
            || preg_match('/\bldap_start_tls\s*\(/i', $contenido)
            || preg_match('/ldaps:\/\//i', $contenido)) {
            return;
        }

        $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
        $this->reportar(
            Severidad::MEDIA,
            $fichero,
            $linea,
            'La conexión LDAP utiliza el puerto 389 según LDAP_PORT/configuración y no se aprecia StartTLS ni LDAPS en el fichero. Las credenciales podrían viajar sin cifrar.',
            'Usa LDAPS o negocia StartTLS y valida el certificado del servidor. Confirma también la configuración efectiva del despliegue.',
            null,
            Certeza::POTENCIAL,
            TipoHallazgo::RIESGO_CONFIGURACION
        );
    }

    private function revisarBypassCake(): void
    {
        if (!$this->proyecto->esCake()) return;
        $env = $this->leerEnv('config/.env');
        if ($env === null || !isset($env['LDAP_BYPASS_USERS'])) return;

        $fichero = 'src/Controller/Admin/UsersController.php';
        $contenido = $this->proyecto->leer($fichero) ?? '';
        if (!preg_match('/LDAP_BYPASS_USERS/', $contenido)
            || !preg_match('/Auth->setUser\s*\(/', $contenido)
            || !preg_match('/Auth->identify\s*\(/', $contenido)) {
            return;
        }

        $linea = $env['LDAP_BYPASS_USERS']['linea'];
        $this->reportar(
            Severidad::CRITICA, 'config/.env', $linea,
            'Existe una lista LDAP_BYPASS_USERS y el controlador combina esa vía con Auth->identify() y Auth->setUser(). Revisa que el fallo de identificación no termine autenticando al usuario por username sin validar su contraseña.',
            'Elimina el bypass de producción. Cualquier cuenta de prueba debe estar aislada por entorno y nunca debe crear una sesión autenticada sin validar una credencial.',
            'LDAP_BYPASS_USERS', Certeza::PROBABLE
        );
    }

    private function revisarRegeneracionSesion(): void
    {
        if (!$this->proyecto->esLaravel()) return;
        $fichero = 'app/Http/Controllers/Auth/AuthController.php';
        $contenido = $this->proyecto->leer($fichero);
        if ($contenido === null || !preg_match('/Auth::login\s*\(/', $contenido, $m, PREG_OFFSET_CAPTURE)) return;

        if (preg_match('/session\s*\(\s*\)\s*->\s*regenerate\s*\(/i', $contenido)
            || preg_match('/->\s*regenerate\s*\(/i', $contenido)) return;

        $linea = substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
        $this->reportar(
            Severidad::MEDIA, $fichero, $linea,
            'Se llama a Auth::login() sin detectar regeneración de la sesión en el controlador. Si ningún middleware posterior la regenera, puede existir riesgo de session fixation.',
            'Regenera la sesión inmediatamente después de autenticar: $request->session()->regenerate(). Comprueba que no exista ya una regeneración centralizada.',
            null, Certeza::POTENCIAL, TipoHallazgo::RIESGO_CONFIGURACION
        );
    }

    private function revisarEnvDistribuido(): void
    {
        $rutas = $this->proyecto->esCake()
            ? ['config/.env', '.env']
            : ['.env'];
        foreach ($rutas as $ruta) {
            if (!$this->proyecto->existe($ruta)) continue;
            $contenido = $this->proyecto->leer($ruta) ?? '';
            if (!preg_match('/^\s*(?:export\s+)?(?:APP_KEY|SECURITY_SALT|DB_PASSWORD|LDAP_PASSWORD|API_KEY_[A-Z0-9_]+|MAIL_PASSWORD)\s*=/mi', $contenido, $m, PREG_OFFSET_CAPTURE)) {
                continue;
            }
            $linea = substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
            $this->reportar(
                Severidad::ALTA, $ruta, $linea,
                'Se ha encontrado un fichero .env con variables sensibles dentro del árbol del proyecto. Su presencia en una copia distribuida o artefacto publicado puede exponer credenciales.',
                'No incluyas .env en ZIP, imágenes ni repositorios. Distribuye solo .env.example y rota los secretos si este fichero salió de un entorno controlado.',
                '.env con variables sensibles', Certeza::PROBABLE, TipoHallazgo::RIESGO_CONFIGURACION
            );
            break;
        }
    }
}
