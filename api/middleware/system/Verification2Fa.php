<?php

namespace app\api\middleware\system;
use app\common\exception\OperateException;
use app\common\library\ResultCode;
use app\common\model\system\User as UserModel;
use app\common\service\user\UserService;
use app\common\service\user\UserTokenService;
use Psr\SimpleCache\InvalidArgumentException;
use support\Log;
use Webman\Event\Event;
use Webman\MiddlewareInterface;
use Webman\Http\Response;
use Webman\Http\Request;

/**
 * API权限中间件
 * @package app\api\middleware\system
 * @author meystack <
 */
class Verification2Fa implements MiddlewareInterface
{
    
    /**
     * 非鉴权方法
     * @var array
     */
    public array $noNeedLogin = [];

    /**
     * 需要2FA验证的控制器数组
     * @var array
     */
    public array $need2faRouters = [
		'/user/auth/login',
		'/user/Auth/changePwd',
        '/User/withdraw',
        '/User/refundRecharge',
        '/User/setSingleLogin',
		'/User/setIptables',
		'/User/setPubkey',
		'/User/setOauthIpTables',
		'/user/Auth/changeEmail',
        '/Express/transaction',
        '/User/setCallbackUrl',
        '/User/resetAuthorization',
        // 根据实际需求添加更多需要2FA验证的路由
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
		$method = '/' . $controller . '/' . $action;

        // 检查是否需要2FA验证
        if (in_array($method, $this->need2faRouters)) {
            $verifyType = $request->post('verifyType');
            $code = $request->post('code');

            // 如果传入了verifyType和code参数，则放行
            if ($verifyType && $code) {
                return $handler($request);
            }

			$userInfo = $request->userInfo;
            // 特殊处理login路由
            if ($method == '/user/Auth/login') {
				// 值为空的直接放行 由控制器自己判断
				if(empty($request->post('nickname'))){
					return $handler($request);
				}
				
				$nickname = $request->post('nickname');
				// 登录支持邮箱和用户名登录
				if (filter_var($nickname, FILTER_VALIDATE_EMAIL)) {
					$where[] = ['email', '=', htmlspecialchars(trim($nickname))];
				} else {
					$where[] = ['nickname', '=', htmlspecialchars(trim($nickname))];
				}
				$userInfo = UserModel::where($where)->find();

				//用户信息是空 或者用户信息不是空而且失败小于5次 则放行
				if (empty($userInfo) || (!empty($userInfo) && $userInfo['login_fail_count'] < 5)) {
					return $handler($request);
				}
            }

            // 特殊处理changeEmail
            if($method == '/user/Auth/changeEmail' && isset($userInfo['google_auth_status']) && $userInfo['google_auth_status'] == 0){
                //如果没有开启google验证 就不验证通过
                return $handler($request);
            }

            $data = [
                'email'					=> $userInfo->email ?? '',
                'google_auth_status'	=> $userInfo->google_auth_status ?? 0,
                'email_status'			=> $userInfo->email_status ?? 0
            ];
            // 如果没有提供有效的验证参数，返回410状态码
            throw new OperateException('请您先进行安全验证', 410, $data);
		}
        
        // 对于不需要2FA验证的路由，直接放行
        return $handler($request);
    }
}
