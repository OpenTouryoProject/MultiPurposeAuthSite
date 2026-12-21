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
using System.Linq;
using System.Security.Claims;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Http.Filters;

using Touryo.Infrastructure.Business.Presentation;
using Touryo.Infrastructure.Framework.Authentication;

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
    /// **基盤のログは、`HttpContext.Current.User.Identity` のクレームを読む**（`MyBaseAsyncApiController.GetClaims`。
    /// 口の処理の前の `OnActionExecuting` で書く）。認証のフィルタはアクションのフィルタより先に動くので、ここで
    /// `Principal` を置けば基盤が読む（基盤も同じく `Principal` を置いていた）。**積む形は、基盤が積んでいたものと同じ。**
    ///
    /// **ログのためだけに使う。口は、この ID を読まない**（判定は口の中。`CmnAccessToken.UserNameForAccessLog`）。
    /// **要求を断らない**（トークンが無い・確かめに通らない・クライアントだけのトークンなら「未認証」）。
    /// **net10.0 版も同じ形**（`ResourceAccessLogIdentityAttribute.cs`）。
    /// </remarks>
    public class ResourceAccessLogIdentityAttribute : System.Attribute, IAuthenticationFilter
    {
        /// <summary>基盤のログが「認証されていない」と出す名前（基盤と同じ文字列）</summary>
        private const string Unauthenticated = "未認証";

        /// <summary>同じ属性を重ねて付けない</summary>
        public bool AllowMultiple
        {
            get { return false; }
        }

        /// <summary>認証：ログのための ID を置く</summary>
        /// <param name="context">HttpAuthenticationContext</param>
        /// <param name="cancellationToken">CancellationToken</param>
        /// <returns>Task</returns>
        public Task AuthenticateAsync(HttpAuthenticationContext context, CancellationToken cancellationToken)
        {
            string authorization = context.Request.Headers.TryGetValues(
                OAuth2AndOIDCConst.HttpHeader_Authorization, out IEnumerable<string> values) ? values.FirstOrDefault() : null;

            string userName = CmnAccessToken.UserNameForAccessLog(authorization);

            List<Claim> claims = new List<Claim>()
            {
                new Claim(ClaimTypes.Name, userName ?? ResourceAccessLogIdentityAttribute.Unauthenticated),
                new Claim(ClaimTypes.Role, ""),
                new Claim(OAuth2AndOIDCConst.UrnScopesClaim, ""),
                new Claim(OAuth2AndOIDCConst.UrnAudienceClaim, ""),
                //  **送信元は、基盤と同じ取り方**（ログの値を変えない）
                new Claim("IpAddress", MyBaseAsyncApiController.GetClientIpAddress(context.Request))
            };

            context.Principal = new ClaimsPrincipal(new List<ClaimsIdentity> { new ClaimsIdentity(claims, "Token") });

            return Task.FromResult(0);
        }

        /// <summary>チャレンジ：何もしない（要求を断らない）</summary>
        /// <param name="context">HttpAuthenticationChallengeContext</param>
        /// <param name="cancellationToken">CancellationToken</param>
        /// <returns>Task</returns>
        public Task ChallengeAsync(HttpAuthenticationChallengeContext context, CancellationToken cancellationToken)
        {
            return Task.FromResult(0);
        }
    }
}
