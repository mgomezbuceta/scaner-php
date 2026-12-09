<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Severidad;

final class ConfiguracionCake extends ReglaProyectoBase
{
    public function id(): string
    {
        return 'CONFIG_CAKEPHP';
    }

    public function titulo(): string
    {
        return 'Configuración insegura de CakePHP';
    }

    protected function revisar(): void
    {
        if (!$this->proyecto->esCake()) {
            return;
        }
        $this->revisarDebug();
        $this->revisarSalt();
        $this->revisarMiddleware();
        $this->revisarEnv();
        $this->revisarSesion();
        if ($this->proyecto->requiereEnProduccion('cakephp/debug_kit')) {
            $this->reportar(Severidad::MEDIA, 'composer.json', $this->lineaDe((string) $this->proyecto->leer('composer.json'), '/cakephp\/debug_kit/'),
                'cakephp/debug_kit está en "require": se instala en producción.',
                'Muévelo a require-dev y carga el plugin solo si debug está activo.');
        }
    }

    private function revisarDebug(): void
    {
        foreach (['config/app.php' => false, 'config/app_local.php' => true] as $fichero => $local) {
            $contenido = $this->proyecto->leer($fichero);
            if ($contenido === null) {
                continue;
            }
            $ignorado = $this->proyecto->ignoradoPorGit($fichero);
            if (($linea = $this->lineaDe($contenido, "/'debug'\s*=>\s*true\b/")) > 0) {
                $this->reportar(($local && $ignorado) ? Severidad::BAJA : Severidad::ALTA, $fichero, $linea,
                    "'debug' está fijado a true en {$fichero}: muestra trazas, consultas SQL y rutas internas.",
                    "Usa filter_var(env('DEBUG', false), FILTER_VALIDATE_BOOLEAN) y DEBUG=false en producción.");
            } elseif (!$local && ($linea = $this->lineaDe($contenido, "/'debug'\s*=>\s*filter_var\(\s*env\(\s*'DEBUG'\s*,\s*true\s*\)/")) > 0) {
                $this->reportar(Severidad::MEDIA, $fichero, $linea,
                    "El valor por defecto de 'debug' en config/app.php es true: si falta la variable DEBUG, la depuración queda activa.",
                    "Usa env('DEBUG', false) en config/app.php.");
            }
        }
    }

    private function revisarSalt(): void
    {
        foreach (['config/app.php', 'config/app_local.php', 'config/.env'] as $fichero) {
            $contenido = $this->proyecto->leer($fichero);
            if ($contenido === null) {
                continue;
            }
            if (($linea = $this->lineaDe($contenido, '/env\(\s*[\'"]SECURITY_SALT[\'"]\s*,\s*[\'"]__SALT__[\'"]\s*\)/')) > 0) {
                $this->reportar(Severidad::ALTA, $fichero, $linea, 'Si no se define SECURITY_SALT, el salt usado es el valor de plantilla __SALT__.', 'Define SECURITY_SALT en el entorno y elimina el valor por defecto.');
            } elseif (($linea = $this->lineaDe($contenido, '/__SALT__/')) > 0) {
                $this->reportar(Severidad::CRITICA, $fichero, $linea, 'Security.salt conserva el valor de plantilla __SALT__.', 'Genera un salt aleatorio largo y guárdalo en la variable de entorno SECURITY_SALT.');
            }
            if ($fichero === 'config/app.php' && ($linea = $this->lineaDe($contenido, "/'salt'\s*=>\s*'[^']{8,}'/")) > 0) {
                $this->reportar(Severidad::ALTA, $fichero, $linea, 'Security.salt está escrito en config/app.php, que se versiona.', 'Muévelo a SECURITY_SALT en el entorno y genera uno nuevo (invalida sesiones/cookies cifradas).');
            }
        }
    }

    private function revisarMiddleware(): void
    {
        $fichero = 'src/Application.php';
        $contenido = $this->proyecto->leer($fichero);
        if ($contenido === null) {
            return;
        }
        $lineaMiddleware = max(1, $this->lineaDe($contenido, '/function\s+middleware\s*\(/'));
        if (!preg_match('/(Session)?CsrfProtectionMiddleware/', $contenido)) {
            $this->reportar(Severidad::ALTA, $fichero, $lineaMiddleware,
                'No se registra CsrfProtectionMiddleware ni SessionCsrfProtectionMiddleware en la cola de middleware.',
                'Añade ->add(new CsrfProtectionMiddleware([\'httponly\' => true])) en Application::middleware().');
        } elseif (($linea = $this->lineaDe($contenido, '/skipCheckCallback/')) > 0) {
            $this->reportar(Severidad::BAJA, $fichero, $linea, 'Hay rutas que se saltan la comprobación CSRF (skipCheckCallback).', 'Verifica que solo afecta a endpoints sin sesión (APIs con token, webhooks firmados).');
        }
        if (preg_match('/CsrfProtectionMiddleware\s*\(\s*\[[^\]]*[\'"]httponly[\'"]\s*=>\s*false/s', $contenido)) {
            $this->reportar(Severidad::BAJA, $fichero, $this->lineaDe($contenido, '/[\'"]httponly[\'"]\s*=>\s*false/'), 'La cookie CSRF no es httponly.', "Usa 'httponly' => true salvo que JavaScript necesite leerla.");
        }
        if (!preg_match('/SecurityHeadersMiddleware/', $contenido)) {
            $this->reportar(Severidad::BAJA, $fichero, $lineaMiddleware,
                'No se usa SecurityHeadersMiddleware (X-Frame-Options, X-Content-Type-Options, Referrer-Policy...).',
                'Añádelo o configura esas cabeceras en el servidor web.');
        }
        if (!preg_match('/HttpsEnforcerMiddleware/', $contenido)) {
            $this->reportar(Severidad::BAJA, $fichero, $lineaMiddleware,
                'No se usa HttpsEnforcerMiddleware (redirección a HTTPS y HSTS).',
                'Añádelo o fuerza HTTPS/HSTS en el servidor web.');
        }
    }

    private function revisarEnv(): void
    {
        if ($this->proyecto->existe('config/.env') && !$this->proyecto->ignoradoPorGit('config/.env')) {
            $this->reportar(Severidad::ALTA, '.gitignore', 0, 'config/.env no está en .gitignore.', 'Añádelo a .gitignore y rota las credenciales si ya se subió.', '');
        }
        if ($this->proyecto->existe('config/app_local.php') && !$this->proyecto->ignoradoPorGit('config/app_local.php')) {
            $this->reportar(Severidad::MEDIA, '.gitignore', 0, 'config/app_local.php (credenciales y salt) no está en .gitignore.', 'Añádelo a .gitignore.', '');
        }
    }

    private function revisarSesion(): void
    {
        $contenido = (string) $this->proyecto->leer('config/app.php');
        if (($linea = $this->lineaDe($contenido, "/'session\.cookie_httponly'\s*=>\s*(false|0)/")) > 0) {
            $this->reportar(Severidad::MEDIA, 'config/app.php', $linea, 'La cookie de sesión no es httponly.', "Elimina el ajuste o ponlo a true.");
        }
        if (($linea = $this->lineaDe($contenido, "/'session\.cookie_secure'\s*=>\s*(false|0)/")) > 0) {
            $this->reportar(Severidad::MEDIA, 'config/app.php', $linea, 'La cookie de sesión no se marca como secure.', 'Ponlo a true si la aplicación se sirve por HTTPS.');
        }
    }
}
