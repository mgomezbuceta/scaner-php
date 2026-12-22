<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Severidad;

final class ConfiguracionLaravel extends ReglaProyectoBase
{
    private const PAQUETES_DEPURACION = [
        'barryvdh/laravel-debugbar' => Severidad::MEDIA,
        'itsgoingd/clockwork' => Severidad::MEDIA,
        'laravel/telescope' => Severidad::BAJA,
        'spatie/laravel-ray' => Severidad::BAJA,
    ];

    public function id(): string
    {
        return 'CONFIG_LARAVEL';
    }

    public function titulo(): string
    {
        return 'Configuración insegura de Laravel';
    }

    protected function revisar(): void
    {
        if (!$this->proyecto->esLaravel()) {
            return;
        }
        $this->revisarEnv();
        $this->revisarConfigApp();
        $this->revisarCsrf();
        $this->revisarCors();
        $this->revisarSesion();
        $this->revisarPaquetes();
    }

    private function revisarEnv(): void
    {
        if ($this->proyecto->existe('.env') && !$this->proyecto->ignoradoPorGit('.env')) {
            $this->reportar(Severidad::ALTA, '.gitignore', 0, '.env no está en .gitignore: las credenciales pueden acabar en el repositorio.', 'Añade .env a .gitignore y, si ya se subió, rota las credenciales.', '');
        }
        $env = $this->leerEnv('.env');
        if ($env === null) {
            return;
        }
        $entorno = strtolower($env['APP_ENV']['valor'] ?? '');
        $produccion = in_array($entorno, ['production', 'prod', 'produccion'], true);
        $debug = strtolower($env['APP_DEBUG']['valor'] ?? 'false');
        if (in_array($debug, ['true', '1', 'on', 'yes'], true)) {
            $this->reportar($produccion ? Severidad::CRITICA : Severidad::BAJA, '.env', $env['APP_DEBUG']['linea'],
                $produccion
                    ? 'APP_DEBUG=true con APP_ENV=production: los errores muestran trazas, variables de entorno y credenciales.'
                    : 'APP_DEBUG=true con un APP_ENV distinto de producción. Correcto en local, crítico si este .env llega a producción.',
                'En producción: APP_DEBUG=false.');
        }
        if (isset($env['APP_KEY']) && $env['APP_KEY']['valor'] === '') {
            $this->reportar(Severidad::ALTA, '.env', $env['APP_KEY']['linea'], 'APP_KEY está vacía: cookies y datos cifrados no están protegidos.', 'Ejecuta php artisan key:generate.');
        }
        if ($produccion && strtolower($env['SESSION_SECURE_COOKIE']['valor'] ?? '') === 'false') {
            $this->reportar(Severidad::MEDIA, '.env', $env['SESSION_SECURE_COOKIE']['linea'], 'SESSION_SECURE_COOKIE=false en producción: la cookie de sesión viaja también por HTTP.', 'Usa SESSION_SECURE_COOKIE=true con HTTPS.');
        }
        if ($produccion && in_array(strtolower($env['LOG_LEVEL']['valor'] ?? ''), ['debug'], true)) {
            $this->reportar(Severidad::BAJA, '.env', $env['LOG_LEVEL']['linea'], 'LOG_LEVEL=debug en producción puede registrar datos sensibles.', 'Usa warning o error en producción.');
        }
    }

    private function revisarConfigApp(): void
    {
        $contenido = $this->proyecto->leer('config/app.php');
        if ($contenido === null) {
            return;
        }
        $patron = "/'debug'\s*=>\s*(\(bool\)\s*)?env\(\s*'APP_DEBUG'\s*,\s*true\s*\)/";
        if (($linea = $this->lineaDe($contenido, $patron)) > 0) {
            $this->reportar(Severidad::BAJA, 'config/app.php', $linea, "El valor por defecto de 'debug' es true: si falta APP_DEBUG en el entorno, el modo depuración queda activo.", "Usa env('APP_DEBUG', false).");
        }
        if (($linea = $this->lineaDe($contenido, "/'debug'\s*=>\s*true/")) > 0) {
            $this->reportar(Severidad::ALTA, 'config/app.php', $linea, "'debug' está fijado a true en config/app.php.", "Usa env('APP_DEBUG', false).");
        }
    }

    private function revisarCsrf(): void
    {
        $candidatos = ['bootstrap/app.php', 'app/Http/Middleware/VerifyCsrfToken.php', 'app/Http/Middleware/ValidateCsrfToken.php', 'app/Http/Kernel.php'];
        foreach ($candidatos as $fichero) {
            $contenido = $this->proyecto->leer($fichero);
            if ($contenido === null) {
                continue;
            }
            // validateCsrfTokens(except: [...]) / preventRequestForgery(except: [...]) / protected $except = [...]
            if (preg_match_all('/(?:(?:validateCsrfTokens|preventRequestForgery)\s*\([^)]*?except\s*:\s*|\$except\s*=\s*)\[(.*?)\]/s', $contenido, $bloques, PREG_OFFSET_CAPTURE)) {
                foreach ($bloques[1] as [$lista, $offset]) {
                    preg_match_all("/['\"]([^'\"]+)['\"]/", $lista, $rutas);
                    if ($rutas[1] === []) {
                        continue;
                    }
                    $linea = substr_count(substr($contenido, 0, $offset), "\n") + 1;
                    $comodin = array_filter($rutas[1], fn ($r) => trim($r, '/') === '*');
                    $this->reportar($comodin ? Severidad::CRITICA : Severidad::BAJA, $fichero, $linea,
                        $comodin
                            ? 'La protección CSRF está desactivada para todas las rutas (*).'
                            : 'Hay ' . count($rutas[1]) . ' ruta(s) excluida(s) de la protección CSRF.',
                        'Excluye solo webhooks firmados por el proveedor y verifica la firma; mueve las APIs al grupo api (sin sesión).');
                }
            }
            if (($linea = $this->lineaDe($contenido, '/->(remove|removeFromGroup)\s*\([^)]*(VerifyCsrfToken|ValidateCsrfToken|PreventRequestForgery)/s')) > 0) {
                $this->reportar(Severidad::CRITICA, $fichero, $linea, 'Se elimina el middleware CSRF del grupo web.', 'No lo elimines; excluye solo URIs concretas.');
            }
        }
        foreach (glob($this->proyecto->rutaAbsoluta('routes') . '/*.php') ?: [] as $ruta) {
            $relativa = 'routes/' . basename($ruta);
            $contenido = (string) $this->proyecto->leer($relativa);
            if (($linea = $this->lineaDe($contenido, '/withoutMiddleware\s*\([^)]*(VerifyCsrfToken|ValidateCsrfToken|PreventRequestForgery|csrf)/is')) > 0) {
                $this->reportar(Severidad::MEDIA, $relativa, $linea, 'Rutas definidas sin el middleware CSRF.', 'Verifica que son endpoints sin sesión (webhooks firmados, APIs con token).');
            }
        }
    }

    private function revisarCors(): void
    {
        $contenido = $this->proyecto->leer('config/cors.php');
        if ($contenido === null) {
            return;
        }
        $linea = $this->lineaDe($contenido, "/'allowed_origins'\s*=>\s*\[\s*'\*'\s*\]/");
        if ($linea === 0) {
            return;
        }
        $credenciales = preg_match("/'supports_credentials'\s*=>\s*true/", $contenido) === 1;
        $this->reportar($credenciales ? Severidad::ALTA : Severidad::BAJA, 'config/cors.php', $linea,
            $credenciales
                ? "CORS permite cualquier origen ('*') con supports_credentials=true."
                : "CORS permite cualquier origen ('*').",
            'Limita allowed_origins a los dominios de tus frontends.');
    }

    private function revisarSesion(): void
    {
        $contenido = $this->proyecto->leer('config/session.php');
        if ($contenido === null) {
            return;
        }
        if (($linea = $this->lineaDe($contenido, "/'http_only'\s*=>\s*false/")) > 0) {
            $this->reportar(Severidad::MEDIA, 'config/session.php', $linea, 'La cookie de sesión es accesible desde JavaScript (http_only=false).', "Usa 'http_only' => true.");
        }
        if (($linea = $this->lineaDe($contenido, "/'same_site'\s*=>\s*(null|'none')/i")) > 0) {
            $this->reportar(Severidad::BAJA, 'config/session.php', $linea, "same_site está a none/null: la cookie se envía en peticiones de otros sitios.", "Usa 'lax' o 'strict'.");
        }
    }

    private function revisarPaquetes(): void
    {
        foreach (self::PAQUETES_DEPURACION as $paquete => $severidad) {
            if ($this->proyecto->requiereEnProduccion($paquete)) {
                $this->reportar($severidad, 'composer.json', $this->lineaDe((string) $this->proyecto->leer('composer.json'), '/' . preg_quote($paquete, '/') . '/'),
                    "{$paquete} está en \"require\": se instala también en producción.",
                    'Muévelo a require-dev o protégelo con un gate y desactívalo por entorno.');
            }
        }
    }
}
