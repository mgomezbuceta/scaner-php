<?php
declare(strict_types=1);

namespace App\Http\Controllers;

use GuzzleHttp\Client;

final class HttpClientController
{
    public function fetch()
    {
        $client = new Client();
        $client->get($_GET['url']); // SSRF: cliente Guzzle creado en variable local
    }
}
