<?php

namespace app\api\middleware\system;
use app\common\exception\OperateException;
use app\common\library\ResultCode;
use app\common\model\system\UserToken;
use app\common\service\user\UserService;
use app\common\service\user\UserTokenService;
use plugin\vcc\service\VccService;
use Psr\SimpleCache\InvalidArgumentException;
use support\Log;
use Webman\Event\Event;
use Webman\MiddlewareInterface;
use Webman\Http\Response;
use Webman\Http\Request;
use support\RateLimiter\Limiter;

/**
 * API权限中间件
 * @package app\api\middleware\system
 * @author meystack <
 */
class ApiPermissions implements MiddlewareInterface
{
    /**
     * 控制器登录鉴权
     * @var bool
     */
    public bool $needLogin = false;

    /**
     * API验证流程
     * @var bool
     */
    public bool $authWorkflow = true;

    /**
     * 禁止登录重复
     * @var array
     */
    public array $repeatLogin = ['login', 'register'];

    /**
     * 子账户权限
     * @var bool
     */
    public array $accountRouters = [
        'user/depostAdress', //充值地址
        'user/financial', //财务记录
        'user/rechargeList', //充值记录
        'user/profitStatistics', //财务上面的统计
        'user/withdrawList', //提现记录
        'user/userStatistics', //个人主页
        'user/inviteList', // 邀请列表
        'user/inviteStatistics', // 邀请统计
        'user/unReadMessageCount', //未读消息数量
        'user/message',//消息列表
        'user/viewMessage',//消息已读
        'user/readAllMessage', //全部消息已读
    ];

    /**
     * 子账户没有权限 
     */
    public array $noAccountPermission = [
        //提现
        'user/withdraw',
        //风险资金退回
        'user/refundRecharge',
        //企业认证
        'user/certifications/companyCertification',
    ];

    /**
     * 非鉴权方法
     * @var array
     */
    public array $noNeedLogin = [];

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
		$app        = request()->getApp();
		$controller = strtolower(request()->getController());
		$action     = request()->getAction();
		$method     = $controller . '/' . $action;
		Limiter::check('ApiPermissions-'.$method.'-'.$request->getRealIp(), 1000, 60 * 10, '请求频率限制,请10分钟后再试'.$method);
		
		$refClass = new \ReflectionClass($request->controller);
        $property = $refClass->getDefaultProperties();
        $this->needLogin = $property['needLogin'] ?? $this->needLogin;
        $this->noNeedLogin = $property['noNeedLogin'] ?? $this->noNeedLogin;
        $this->repeatLogin  = $property['repeatLogin'] ?? $this->repeatLogin;

        // 是否验证登录器
        $request->platform = 'web';
        $token = $request->header('token', '');
        // $request->userId = UserTokenService::checkToken($token) ?: 0;
        $request->userId = 16;
        $request->userInfo = UserService::userInfo($request->userId);
        $request->accountId = 0;
        $request->accountInfo = null;
        $request->token = $token;
		
        if ($this->needLogin && !in_array($action, $this->noNeedLogin)) {
          if($request->userId == 0 || !$request->userInfo) {
            throw new OperateException(ResultCode::AUTH_ERROR['msg'], ResultCode::AUTH_ERROR['code']);
          }

          // 速汇权限
          if(strpos($controller, 'express') !== false){
            $config = VccService::getVccUserConfig($request->userId);
            //子账户没有速汇权限
            if($config['allow_express'] == 0 || $request->userInfo->getAttr('parent_uid') > 0){
                throw new OperateException('当前用户没有速汇权限',420);
            }
          }

          // 子账户判断处理
          if ($request->userInfo->getAttr('parent_uid') > 0) {
                $accountExpireTime = $request->userInfo->getAttr('account_expire_time');
                // 1. 子账户过期检查
                if (!empty($accountExpireTime) && strtotime($accountExpireTime.' 23:59:59') < time()) {
                    UserService::logoutAll($request->userId, '当前子账户已过期');
                    throw new OperateException('当前子账户于 '.$accountExpireTime.' 已过期', 422);
                }

                // 2. 子账户权限限制检查
                if (in_array($method, $this->noAccountPermission)) {
                    throw new OperateException('当前子用户没有权限', 421);
                }

                // 3. 子账户有权限路由处理
                if (in_array($method, $this->accountRouters) || strpos($method, 'vcc/') !== false) {
                    // 子账户权限 - 替换为主账号信息，子账户信息存入accountId和accountInfo
                    $request->accountId = $request->userInfo->getAttr('id');
                    $request->accountInfo = $request->userInfo;
                    $request->userId = $request->userInfo->getAttr('parent_uid');
                    $request->userInfo = UserService::userInfo($request->userId);
                }
            }
        }

        // 检查IP白名单
        if (!empty($request->userInfo->iptables)) {
            $userAgent = $request->header('user-agent');
            $userBrowser = preg_replace('/[^(]+\((.*?)[^)]+\) .*?/', '$1', $userAgent);

            UserService::checkIp((string) $request->userInfo->iptables ?? '', $request->getRealIp(), $request->userId,-100,$token, $userBrowser);
        }
        /** @var Response $response */
        $response = $handler($request);
        return $response;
    }
}
