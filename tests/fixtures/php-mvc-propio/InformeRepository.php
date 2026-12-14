<?php
declare(strict_types=1);

final class InformeRepository
{
    public function __construct(private PDO $db)
    {
    }

    public function buscarPorId(int $id): array
    {
        $statement = $this->db->prepare('SELECT * FROM informes WHERE id = ?');
        $statement->execute([$id]);
        return $statement->fetchAll();
    }

    public function buscarDesdePeticion(): array
    {
        $id = $_GET['id'];
        return $this->db->query('SELECT * FROM informes WHERE id = ' . $id)->fetchAll(); // SQL_INYECCION
    }
}
