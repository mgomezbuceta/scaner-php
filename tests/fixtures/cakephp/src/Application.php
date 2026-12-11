<?php
namespace App;
class Application extends BaseApplication
{
    public function middleware(MiddlewareQueue $middlewareQueue): MiddlewareQueue
    {
        $csrf = new CsrfProtectionMiddleware();
        $csrf->skipCheckCallback(function ($request) {
            // return true; // seguro: comentario, no ejecuta ningún bypass
        });
        return $middlewareQueue->add($csrf)->add(new RoutingMiddleware($this))->add(new BodyParserMiddleware());
    }
}
