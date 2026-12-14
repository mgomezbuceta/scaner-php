<?php
declare(strict_types=1);

final class InformeController
{
    public function __construct(
        private InformeRepository $informes,
        private PDO $db,
    ) {
    }

    public function show(): void
    {
        $this->informes->buscarPorId($_GET['id']); // seguro
        $id = $_GET['id'];
        $sql = "SELECT * FROM informes WHERE id = " . $id;
        $this->db->query($sql); // SQL_INYECCION

        echo $_GET['mensaje']; // XSS_SALIDA

        $ruta = $_GET['fichero'];
        file_get_contents($ruta); // RUTA_TRAVERSAL

        exec('cat ' . $_GET['comando']); // COMANDO_INYECCION

        $this->db->prepare('SELECT * FROM informes WHERE id = ?')->execute([$_GET['id']]); // seguro
        file_get_contents('/var/app/config/parametros.json'); // seguro
        exec('cat ' . escapeshellarg($_GET['fichero'])); // seguro
    }
}
