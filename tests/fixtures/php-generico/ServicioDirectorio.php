<?php
declare(strict_types=1);

final class ServicioDirectorio
{
    public function buscar($ldap, string $base, string $usuario): void
    {
        $filtro = '(uid=' . $usuario . ')';
        ldap_search($ldap, $base, $filtro);
    }
}
