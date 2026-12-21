//**********************************************************************************
//* テンプレート
//**********************************************************************************

// 以下のLicenseに従い、このProjectをTemplateとして使用可能です。Release時にCopyright表示してSublicenseして下さい。
// https://github.com/OpenTouryoProject/MultiPurposeAuthSite/blob/master/license/LicenseForTemplates.txt

//**********************************************************************************
//* クラス名        ：ResourceAccessLogIdentityAttribute
//* クラス日本語名  ：資源サーバの ACCESS ログに、トークンの利用者の名前と送信元を渡す属性
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/22  玄人 幸道         新規（#613）
//**********************************************************************************

using MultiPurposeAuthSite.TokenProviders;

using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;

using Microsoft.AspNetCore.Mvc.Filters;

using Touryo.Infrastructure.Framework.Authentication;
using Touryo.Infrastructure.Framework.Util;

namespace MultiPurposeAuthSite
{
    /// <summary>
    /// **資源サーバの ACCESS ログに、トークンの利用者の名前と送信元を渡す**（#613）。
    /// </summary>
    /// <remarks>
    /// **Open棟梁 の基盤（`MyBaseAsyncApiController`）の Bearer の確かめの代わり**に付ける（基盤の属性は `None` にする）。
    /// 基盤は期待する `aud` を `OAuth2AndOidcClientID`（MPAS では ID 連携で上流に登録した MPAS の client_id）から読むので、
    /// MPAS が RP に出すトークンは通らず、ログの利用者の名前はいつも「未認証」だった（#612・#613）。
    ///
    /// **基盤のログは、`HttpContext.User` の、認証の種類が "Token" の ID のクレームを読む**（`MyBaseAsyncApiController.GetClaims`。
    /// 口の処理の前の `OnActionExecuting` で書く）。認可のフィルタはアクションのフィルタより先に動くので、ここで積めば基盤が読む。
    /// **積む形は、基盤が積んでいたものと同じ**（利用者の名前・空のロールと範囲と aud・送信元）。
    ///
    /// **ログのためだけに使う。口は、この ID を読まない**（判定は口の中。`CmnAccessToken.UserNameForAccessLog`）。
    /// **要求を断らない**（トークンが無い・確かめに通らない・クライアントだけのトークンなら「未認証」）。
    /// **net48 版も同じ形**（`App_Start/ResourceAccessLogIdentityAttribute.cs`）。
    /// </remarks>
    public class ResourceAccessLogIdentityAttribute : System.Attribute, IAsyncAuthorizationFilter
    {
        /// <summary>基盤のログが「認証されていない」と出す名前（基盤と同じ文字列）</summary>
        private const string Unauthenticated = "未認証";

        /// <summary>認可の前：ログのための ID を積む</summary>
        /// <param name="context">AuthorizationFilterContext</param>
        /// <returns>Task</returns>
        public Task OnAuthorizationAsync(AuthorizationFilterContext context)
        {
            string userName = CmnAccessToken.UserNameForAccessLog(
                context.HttpContext.Request.Headers[OAuth2AndOIDCConst.HttpHeader_Authorization].ToString());

            List<Claim> claims = new List<Claim>()
            {
                new Claim(ClaimTypes.Name, userName ?? ResourceAccessLogIdentityAttribute.Unauthenticated),
                new Claim(ClaimTypes.Role, ""),
                new Claim(OAuth2AndOIDCConst.UrnScopesClaim, ""),
                new Claim(OAuth2AndOIDCConst.UrnAudienceClaim, ""),
                //  **送信元は、基盤と同じ取り方**（ログの値を変えない）
                new Claim("IpAddress", (new GetClientIpAddress()).GetAddress())
            };

            context.HttpContext.User.AddIdentity(new ClaimsIdentity(claims, "Token"));

            return Task.CompletedTask;
        }
    }
}
