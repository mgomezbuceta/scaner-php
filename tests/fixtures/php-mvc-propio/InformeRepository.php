<?php
declare(strict_types=1);

final class InformeRepository
{
    public function __construct(private PDO $db)
    {
    }

    public function buscarPorId(int $id): array
    {
        return $this->db->query('SELECT * FROM informes WHERE id = ' . $id)->fetchAll();
    }
}
