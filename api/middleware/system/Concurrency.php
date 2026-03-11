<?php

namespace app\api\middleware\system;
use app\common\exception\OperateException;
use Psr\SimpleCache\InvalidArgumentException;
use support\Redis;
use Webman\MiddlewareInterface;
use Webman\Http\Response;
use Webman\Http\Request;

/**
 * 处理并发中间件
 * @package app\api\middleware\system
 * @author meystack <
 */
class Concurrency implements MiddlewareInterface
{
    
    /**
     * 非鉴权方法
     * @var array
     */
    public array $noNeedLogin = [];

    /**
     * 需要处理并发的控制器数组
     * @var array
     */
    public array $needConcurrencyRouters = [
        '/vcc/in' => 2,
        '/vcc/out' => 1,
        '/vcc/create' => 2,
        '/express/transaction' => 2,
        '/user/withdraw' => 1,
        '/user/depostAdress' => 1,
        '/user/refundRecharge' => 2
    ];

    /**
     * 校验权限
     * @param \support\Request|Request $request
     * @param callable $handler
     * @return Response
     * @throws InvalidArgumentException
     * @throws \ReflectionException
     */
    public function process(\support\Request|Request $request, callable $handler): Response
    {
        // 获取当前请求的控制器和方法
        $controller = $request->getController();
        $action = $request->getAction();
		$method = strtolower('/' . $controller) . '/' . $action;

        $needConcurrencyRouters = array_keys($this->needConcurrencyRouters);
        // 检查是否需要处理并发
        if (in_array($method, $needConcurrencyRouters)) {
            $lockKey = 'concurrency_card_lock:api:' . $method . ':' . $request->userId;
            $acquired = Redis::client()->set($lockKey, 1, ['nx', 'ex' => 5]);
            if (!$acquired) {
                throw new OperateException('操作频繁，请稍后再试',460);
            }
		}
        
        // 对于不需要处理并发的路由，直接放行
        $response = $handler($request);

        if (in_array($method, $needConcurrencyRouters)) {
            sleep($this->needConcurrencyRouters[$method] ?? 1);   // 防止业务还在执行时，延迟释放锁
            Redis::del($lockKey);
        }
        return $response;
    }
}
