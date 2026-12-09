<?php
return [
    'debug' => filter_var(env('DEBUG', true), FILTER_VALIDATE_BOOLEAN),
    'Security' => ['salt' => env('SECURITY_SALT', '__SALT__')],
    'Datasources' => ['default' => ['password' => 'FALSO_password_de_prueba_0000']],
];
