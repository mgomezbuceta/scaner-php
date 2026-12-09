<?php
declare(strict_types=1);

namespace App\Controller;

use Cake\Http\Client;

final class RemoteController extends AppController
{
    public function fetch()
    {
        $client = new Client();
        $client->request($_GET['url']); // SSRF: Cake Http Client recibe URL controlada
    }
}
