//**********************************************************************************
//* Copyright (C) 2026 Hitachi Solutions,Ltd.
//**********************************************************************************

#region Apache License
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
#endregion

//**********************************************************************************
//* クラス名        ：IdFederationSaml2Replay
//* クラス日本語名  ：ID 連携（SAML2）の応答を、1 回だけ使わせる
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/12/13  玄人 幸道         新規（SAML Profiles §4.1.4.5。#533）
//**********************************************************************************

using MultiPurposeAuthSite.TokenProviders;
using MultiPurposeAuthSite.Util.IdP;

using System;

namespace MultiPurposeAuthSite.SamlProviders
{
    /// <summary>
    /// ID 連携（MPAS が SP の役）で受けた上流の SAML2 の応答を、**1 回だけ使わせる**（#533）。
    /// </summary>
    /// <remarks>
    /// **SAML Profiles §4.1.4.5**：「The service provider MUST ensure that bearer assertions are not replayed,
    /// by maintaining the set of used ID values for the length of time for which the assertion would be considered valid」。
    /// **以前は、開始の状態の Cookie をブラウザから消すだけで、サーバの側に記録を残さず**、
    /// **写した Cookie と応答の組は、Cookie の期限まで何度でも通った**（#533）。
    ///
    /// | | |
    /// |---|---|
    /// | **何を記録するか** | **送った要求の ID**（部品が照合した `InResponseTo`）。**Assertion の ID ではない**（下記） |
    /// | **いつ記録するか** | **検証に通った後**（署名・Issuer・Audience・Recipient・InResponseTo・RelayState・期限）。**壊れた応答で記録を焼かせない** |
    /// | **どう判定するか** | **記録できたら初回、できなかったら 2 回目**（読んでから書かない。`ClientAssertionProvider` の判定） |
    /// | **いつまで持つか** | **Assertion の `NotOnOrAfter` と、開始の状態の期限（`IdFederationStateCookie.Lifetime`）の遅い方の 60 秒後まで** |
    ///
    /// - **送った要求の ID で足りる理由**：**IdP から始まる応答（`InResponseTo` の無いもの）は受けない**（#449）ので、
    ///   **受ける応答は、どれも開始で控えた要求の ID と照合済み**である。その ID を使い切りにすれば、同じ応答（と、同じ開始に対する別の応答）は 2 回通らない。
    ///   **Assertion の ID は部品の検証の結果に無く**、XML から読み直すと、**署名した Assertion とは別の要素の ID を読む**（XML Signature Wrapping）危険がある
    /// - **要求の ID は MPAS が作る値**（上流が決めない）なので、上流ごとに分けなくても衝突しない
    /// - **記録先は `ClientAssertionProvider` の表を使い回す**（#472。DDL を変えない。持つ期限を行ごとに決められ、掃除も効く）。
    ///   **名前の空間を分ける**（`Namespace` と要求の ID の組の指紋）ので、`client_assertion` の記録と混ざらない
    /// - **記録できない（表が無い・繋がらない）なら、通さない**（使い回しを止められないため。`ClientAssertionProvider` と同じ）
    /// - **`mem` はプロセスごと**（複数のサーバで止めるのは、DB のストアのとき）
    /// - **OIDC の ID 連携には当てない**（認可コードは、上流が 1 回だけ引き換える）
    /// </remarks>
    public static class IdFederationSaml2Replay
    {
        /// <summary>記録の名前の空間（`client_assertion` の `iss` に当たる値。クライアントの `client_id` と重ならない URN）</summary>
        private const string Namespace = "urn:mpas:id-federation:saml2:request-id";

        /// <summary>検証に通った応答を使ったことを記録する</summary>
        /// <param name="requestId">送った要求の ID（開始で控え、部品が `InResponseTo` と照合したもの）</param>
        /// <param name="notOnOrAfterUtc">Assertion の期限（部品の結果の `NotOnOrAfter`。UTC。無ければ null）</param>
        /// <param name="nowUtc">いまの時刻（UTC）</param>
        /// <returns>**初めてなら true。** **2 回目、または記録できなければ false**</returns>
        public static bool TryUseOnce(string requestId, DateTime? notOnOrAfterUtc, DateTime nowUtc)
        {
            if (string.IsNullOrEmpty(requestId))
            {
                // 呼び出し側は、要求の ID が無ければ検証の前に断る（念のため）。
                return false;
            }

            return ClientAssertionProvider.TryRecord(
                ClientAssertionProvider.CreateId(IdFederationSaml2Replay.Namespace, requestId),
                ClientAssertionProvider.KeepUntil(IdFederationSaml2Replay.KeepUntilUnixSeconds(notOnOrAfterUtc, nowUtc)));
        }

        /// <summary>記録を持つ期限の基準（UNIX 時間の秒。`ClientAssertionProvider.KeepUntil` が 60 秒を足す）</summary>
        /// <param name="notOnOrAfterUtc">Assertion の期限（UTC。無ければ null）</param>
        /// <param name="nowUtc">いまの時刻（UTC）</param>
        /// <returns>Assertion の期限と、開始の状態の期限の遅い方</returns>
        /// <remarks>
        /// **開始の状態の期限は、いまから `Lifetime` 後で上から押さえる**（状態は開始のときに作るので、実際の期限はそれより前）。
        /// **Assertion の期限より後に状態が残っても、期限の過ぎた応答は部品が断る**が、**状態の期限までは持つ**（写した Cookie が通る間は、記録も残す）。
        /// </remarks>
        internal static double KeepUntilUnixSeconds(DateTime? notOnOrAfterUtc, DateTime nowUtc)
        {
            DateTime state = DateTime.SpecifyKind(nowUtc, DateTimeKind.Utc).Add(IdFederationStateCookie.Lifetime);
            DateTime until = state;

            if (notOnOrAfterUtc.HasValue)
            {
                DateTime assertion = DateTime.SpecifyKind(notOnOrAfterUtc.Value, DateTimeKind.Utc);

                if (until < assertion)
                {
                    until = assertion;
                }
            }

            return new DateTimeOffset(until).ToUnixTimeSeconds();
        }
    }
}
