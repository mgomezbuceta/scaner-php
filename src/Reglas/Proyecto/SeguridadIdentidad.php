<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\\Certeza;
use ScanerPhp\Nucleo\\Severidad;
use ScanerPhp\Nucleo\\TipoHallazgo;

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
            if ($contenido === null) continue;

            if (preg_match('/ldap_search\\s*\\([^;]*?(?:\\$[A-Za-z_][A-Za-z0-9_]*\\s*\\.|\\.\\s*\\$[A-Za-z_][A-Za-z0-9_]*|[\'\"][^\'\"]*\\$[A-Za-z_][A-Za-z0-9_]*)/is', $contenido, $m, PREG_OFFSET_CAPTURE)
                && !preg_match('/ldap_escape\\s*\\([^;]*LDAP_ESCAPE_FILTER/is', $contenido)) {
                $linea = substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
                $this->reportar(
                    Severidad::ALTA, $fichero, $linea,
                    'El filtro de ldap_search parece concatenar una variable sin escapar. Si contiene el nombre de usuario recibido externamente, puede permitir LDAP filter injection.',
                    'Escapa cada valor dinámico con ldap_escape($valor, \'\', LDAP_ESCAPE_FILTER) antes de construir el filtro LDAP.',
                    null, Certeza::PROBABLE
                );
            }

            $conexionInsegura = preg_match('/ldap_connect\\s*\\([^;]*,\\s*389\\s*\\)/is', $contenido, $m, PREG_OFFSET_CAPTURE)
                || preg_match('/ldap_connect\\s*\\([^;]*:\\s*389\\b/is', $contenido, $m, PREG_OFFSET_CAPTURE);
            if ($conexionInsegura && !preg_match('/ldap_start_tls\\s*\\(/i', $contenido)
                && !preg_match('/ldaps:\\/\\//i', $contenido)) {
                $linea = substr_count(substr($contenido, 0, $m[0][1]), "\n") + 1;
                $this->reportar(
                    Severidad::MEDIA, $fichero, $linea,
                    'La conexión LDAP parece usar el puerto 389 sin evidencias de StartTLS en el mismo fichero. Las credenciales podrían viajar sin cifrar.',
                    'Usa LDAPS o negocia StartTLS y valida el certificado del servidor. Confirma también la configuración efectiva del despliegue.',
                    null, Certeza::POTENCIAL, TipoHallazgo::RIESGO_CONFIGURACION
                );
            }
        }
    }

    private function revisarBypassCake(): void
    {
        if (!$this->proyecto->esCake()) return;
        $env = $this->leerEnv('config/.env');
        if ($env === null || !isset($env['LDAP_BYPASS_USERS'])) return;

        $fichero = 'src/Controller/Admin/UsersController.php';
        $contenido = $this->proyecto->leer($fichero) ?? '';
        if (!preg_match('/LDAP_BYPASS_USERS/', $contenido)
            || !preg_match('/Auth->setUser\\s*\\(/', $contenido)
            || !preg_match('/Auth->identify\\s*\\(/', $contenido)) {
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
        if ($contenido === null || !preg_match('/Auth::login\\s*\\(/', $contenido, $m, PREG_OFFSET_CAPTURE)) return;

        if (preg_match('/session\\s*\\(\\s*\\)\\s*->\\s*regenerate\\s*\\(/i', $contenido)
            || preg_match('/->\\s*regenerate\\s*\\(/i', $contenido)) return;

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
            if (!preg_match('/^(?:APP_KEY|SECURITY_SALT|DB_PASSWORD|LDAP_PASSWORD|API_KEY_[A-Z0-9_]+|MAIL_PASSWORD)\\s*=/mi', $contenido, $m, PREG_OFFSET_CAPTURE)) {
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
