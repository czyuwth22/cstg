<?php

namespace app\api\middleware\system;

use Webman\MiddlewareInterface;
use Webman\Http\Response;
use Webman\Http\Request;

class Lang implements MiddlewareInterface
{
	public function process(Request $request, callable $handler) : Response
	{
		$lang = $request->header('Lang');
		$lang = empty($lang) ? 'zh-CN' : $lang;
		locale(session('lang', $lang));
		return $handler($request);
	}
}
