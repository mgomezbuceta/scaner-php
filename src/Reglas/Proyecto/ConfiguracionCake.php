<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use ScanerPhp\Nucleo\Certeza;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Nucleo\TipoHallazgo;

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
        } elseif (($linea = $this->lineaDe($contenido, '/skipCheckCallback/')) > 0 && $this->callbackOmiteCsrf($contenido)) {
            $this->reportar(Severidad::BAJA, $fichero, $linea, 'El callback de skipCheckCallback puede omitir la comprobación CSRF.', 'Verifica que solo afecta a endpoints sin sesión (APIs con token, webhooks firmados).');
        }
        if (preg_match('/CsrfProtectionMiddleware\s*\(\s*\[[^\]]*[\'"]httponly[\'"]\s*=>\s*false/s', $contenido)) {
            $this->reportar(Severidad::BAJA, $fichero, $this->lineaDe($contenido, '/[\'"]httponly[\'"]\s*=>\s*false/'), 'La cookie CSRF no es httponly.', "Usa 'httponly' => true salvo que JavaScript necesite leerla.");
        }
        if (!preg_match('/SecurityHeadersMiddleware/', $contenido)) {
            $this->reportar(Severidad::BAJA, $fichero, $lineaMiddleware,
                'No se usa SecurityHeadersMiddleware (X-Frame-Options, X-Content-Type-Options, Referrer-Policy...).',
                'Añádelo o configura esas cabeceras en el servidor web.',
                null, Certeza::POTENCIAL, TipoHallazgo::RECOMENDACION);
        }
        if (!preg_match('/HttpsEnforcerMiddleware/', $contenido)) {
            $this->reportar(Severidad::BAJA, $fichero, $lineaMiddleware,
                'No se usa HttpsEnforcerMiddleware (redirección a HTTPS y HSTS).',
                'Añádelo o fuerza HTTPS/HSTS en el servidor web.',
                null, Certeza::POTENCIAL, TipoHallazgo::RECOMENDACION);
        }
    }


    /**
     * Solo considera vulnerable un callback que pueda devolver un valor verdadero.
     * Ignora comentarios y callbacks vacíos que devuelven null implícitamente.
     */
    private function callbackOmiteCsrf(string $contenido): bool
    {
        $tokens = [];
        foreach (token_get_all($contenido) as $token) {
            if (is_array($token) && in_array($token[0], [T_COMMENT, T_DOC_COMMENT, T_WHITESPACE], true)) {
                continue;
            }
            $tokens[] = $token;
        }

        $cantidad = count($tokens);
        for ($i = 0; $i < $cantidad; $i++) {
            if (!is_array($tokens[$i]) || strtolower($tokens[$i][1]) !== 'skipcheckcallback') {
                continue;
            }

            $inicio = null;
            for ($j = $i + 1; $j < $cantidad; $j++) {
                $texto = is_array($tokens[$j]) ? strtolower($tokens[$j][1]) : $tokens[$j];
                if ($texto === 'function' || $texto === 'fn') {
                    $inicio = $j;
                    break;
                }
                if ($texto === ';' || $texto === ')') {
                    break;
                }
            }
            if ($inicio === null) {
                continue;
            }

            $esFlecha = strtolower(is_array($tokens[$inicio]) ? $tokens[$inicio][1] : '') === 'fn';
            if ($esFlecha) {
                for ($j = $inicio + 1; $j < $cantidad; $j++) {
                    $texto = is_array($tokens[$j]) ? $tokens[$j][1] : $tokens[$j];
                    if ($texto === '=>') {
                        $j++;
                        return $this->expresionPuedeSerVerdadera($tokens, $j);
                    }
                }
                continue;
            }

            $apertura = null;
            for ($j = $inicio + 1; $j < $cantidad; $j++) {
                if ($tokens[$j] === '{') {
                    $apertura = $j;
                    break;
                }
            }
            if ($apertura === null) {
                continue;
            }

            $profundidad = 1;
            for ($j = $apertura + 1; $j < $cantidad && $profundidad > 0; $j++) {
                if ($tokens[$j] === '{') {
                    $profundidad++;
                    continue;
                }
                if ($tokens[$j] === '}') {
                    $profundidad--;
                    continue;
                }
                if (is_array($tokens[$j]) && $tokens[$j][0] === T_RETURN
                    && $this->expresionPuedeSerVerdadera($tokens, $j + 1)) {
                    return true;
                }
            }
            return false;
        }

        return false;
    }

    /** @param list<array|string> $tokens */
    private function expresionPuedeSerVerdadera(array $tokens, int $inicio): bool
    {
        $cantidad = count($tokens);
        $expresion = [];
        $parentesis = 0;
        $corchetes = 0;
        for ($i = $inicio; $i < $cantidad; $i++) {
            $token = $tokens[$i];
            $texto = is_array($token) ? strtolower($token[1]) : $token;
            if ($texto === '(') {
                $parentesis++;
            } elseif ($texto === ')') {
                if ($parentesis === 0 && $corchetes === 0) {
                    break;
                }
                $parentesis--;
            } elseif ($texto === '[') {
                $corchetes++;
            } elseif ($texto === ']') {
                $corchetes--;
            } elseif (($texto === ';' || $texto === ',') && $parentesis === 0 && $corchetes === 0) {
                break;
            }
            $expresion[] = $texto;
        }
        if ($expresion === []) {
            return false;
        }
        return !(count($expresion) === 1 && in_array($expresion[0], ['false', 'null', '0'], true));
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
