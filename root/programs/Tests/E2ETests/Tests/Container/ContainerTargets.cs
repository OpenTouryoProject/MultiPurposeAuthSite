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
//* クラス名        ：ContainerTargets
//* クラス日本語名  ：コンテナ配備のテスト対象（#284）
//*
//* 作成日時        ：－
//* 作成者          ：－
//* 更新履歴        ：－
//*
//*  日時        更新者            内容
//*  ----------  ----------------  -------------------------------------------------
//*  2026/10/08  玄人 幸道         新規（#284）
//*  2026/10/13  玄人 幸道         2つ目の上流コンテナを足した（#292 の段階 1）
//*  2026/10/31  玄人 幸道         store\ から Container\E2E\ へ移したのに合わせた（#318）
//*  2026/11/07  玄人 幸道         コンテナの構成を、マウントする手元の appsettings.json から読む。スクリプト名を #340 の後のものにした（#340）
//*  2026/12/08  玄人 幸道         MPAS でないサービス（Keycloak）の環境変数を読む ServiceEnv を足した（#470）
//*  2026/12/20  玄人 幸道         STS 専用モードの上流コンテナのキーを足した（#594）
//*  2026/12/31  玄人 幸道         STS 専用モード（LDAP）の上流コンテナのキーを足した（#641）
//**********************************************************************************

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json;

using MultiPurposeAuthSite.Tests.E2E.Infrastructure;

using Xunit;

namespace MultiPurposeAuthSite.Tests.E2E.Tests.Container
{
    /// <summary>
    /// `container/E2E/` のコンテナ（上流 / 下流）を、テスト対象として扱う（#284）。
    /// </summary>
    /// <remarks>
    /// **ホストの core / netfx（`TestEnv`）とは別に持つ。**
    /// **`AllTargets` に混ぜない** — 混ぜると既存の全テストが増え、
    /// **その大半は同じコードの再計測**になる。**ここで測るのは配備の差だけである。**
    ///
    /// **実効設定は「`container/E2E/app/publish/appsettings.json` ＋ compose の環境変数」**である。
    /// **ファイルだけ読むと、compose が上書きした分が分からない**ので、
    /// **`docker inspect` で稼働中コンテナの環境変数を読み、重ねる**（`AppConfig.Overlay`）。
    ///
    /// | 読む先 | 何が取れるか |
    /// |---|---|
    /// | `publish/appsettings.json` | `TestUserPWD`、自己テスト用のクライアント（`TestClient`〜） |
    /// | `docker inspect` の `Env` | 自分の URL、`IssuerId`、ID 連携の宛先、ID 連携のクライアント |
    ///
    /// **テストにも、テスト設定にも秘密を書かない**（`14_TESTING.md` 9 節）。
    ///
    /// **ストアは両方とも `mem` 固定**（compose。切り替えない）。
    /// **測るのは配備の差であり、どれもストアに依存しない。**
    ///
    /// **建っていなければ Skip する**（DB ストアや IIS Express と同じ扱い）。
    /// </remarks>
    public static class ContainerTargets
    {
        /// <summary>上流コンテナのキー</summary>
        public const string UpstreamKey = "upstream";

        /// <summary>下流コンテナのキー</summary>
        public const string DownstreamKey = "downstream";

        /// <summary>2 つ目の上流コンテナのキー（#292 の段階 1）</summary>
        /// <remarks>
        /// **`BothContainers` には入れない。**
        /// **入れると既存の `CN-*` が 1.5 倍になり、その大半は同じコードの再計測**になる
        /// （**測る値打ちがあるのは「上流が n 件」の部分だけ**である）。
        /// </remarks>
        public const string Upstream2Key = "upstream2";

        /// <summary>STS 専用モードの上流コンテナのキー（#594・#582）</summary>
        /// <remarks>
        /// **`BothContainers` には入れない**（STS 専用モードでは、種データの利用者でサインインできない。管理者だけ）。
        /// </remarks>
        public const string StsOnlyKey = "stsonly";

        /// <summary>STS 専用モードの上流で、利用者を LDAP から引くコンテナのキー（#641）</summary>
        /// <remarks>
        /// **`BothContainers` には入れない**（利用者は LDAP の種の利用者だけ。`container/E2E/ldap/entrypoint.sh`）。
        /// </remarks>
        public const string StsLdapKey = "stsldap";

        /// <summary>compose のプロジェクト名（`container/E2E/docker-compose.yml` の `name:`。#318）</summary>
        private const string ComposeProject = "mpas-e2e";

        private static readonly object _lock = new object();

        private static readonly Dictionary<string, TargetInfo> _targets =
            new Dictionary<string, TargetInfo>(StringComparer.OrdinalIgnoreCase);

        private static readonly Dictionary<string, string> _unavailable =
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        /// <summary>両方のコンテナ</summary>
        public static IEnumerable<object[]> BothContainers
        {
            get
            {
                yield return new object[] { ContainerTargets.UpstreamKey };
                yield return new object[] { ContainerTargets.DownstreamKey };
            }
        }

        /// <summary>下流コンテナのみ</summary>
        public static IEnumerable<object[]> DownstreamOnly
        {
            get
            {
                yield return new object[] { ContainerTargets.DownstreamKey };
            }
        }

        /// <summary>
        /// テスト対象（コンテナ）を返す。**使えなければ Skip する。**
        /// </summary>
        /// <param name="key">upstream / downstream</param>
        /// <returns>TargetInfo</returns>
        public static TargetInfo Target(string key)
        {
            lock (ContainerTargets._lock)
            {
                TargetInfo target;

                if (ContainerTargets._targets.TryGetValue(key, out target))
                {
                    return target;
                }

                string reason;

                if (ContainerTargets._unavailable.TryGetValue(key, out reason))
                {
                    Skip.If(true, reason);
                }

                target = ContainerTargets.Build(key, out reason);

                if (target == null)
                {
                    ContainerTargets._unavailable[key] = reason;
                    Skip.If(true, reason);
                }

                ContainerTargets._targets[key] = target;
                return target;
            }
        }

        /// <summary>
        /// テスト対象（コンテナ）のクライアントを返す。**使えなければ Skip する。**
        /// </summary>
        /// <param name="key">upstream / downstream</param>
        /// <returns>IdPClient</returns>
        public static IdPClient Client(string key)
        {
            TargetInfo target = ContainerTargets.Target(key);

            Skip.IfNot(target.IsReachable(),
                target.UnavailableReason ?? "コンテナが起動していません。");

            // **種データを作らせる**（`GET /Account/Login` で `CreateData` が走る。#264）。
            //   **`mem` なので、作り直すたびに要る。**
            target.EnsureSeedData();

            return new IdPClient(target);
        }

        /// <summary>テスト対象を組み立てる（できなければ null と理由を返す）</summary>
        /// <param name="key">upstream / downstream</param>
        /// <param name="reason">使えない理由</param>
        /// <returns>TargetInfo。使えなければ null</returns>
        private static TargetInfo Build(string key, out string reason)
        {
            reason = null;

            // **コンテナがマウントする、手元の appsettings.json を構成として読む**（#340）。
            //   **publish の成果物の appsettings.json は雛形**（`1_PublishIdP.ps1` が差し替える）なので、読まない。
            //   **パスは container\E2E\docker-compose.yml の volumes と同じ**（net10.0 版の手元の設定）。
            string configPath = Path.GetFullPath(Path.Combine(
                TestEnv.ProgramsDir, "MultiPurposeAuthSiteCore", "MultiPurposeAuthSiteCore", "appsettings.json"));

            if (!File.Exists(configPath))
            {
                reason = "コンテナの構成が見つかりません（" + configPath + "）。"
                    + "net10.0 版の appsettings.json を雛形から作ってください（コンテナも、これをマウントして起動する。#340）。";
                return null;
            }

            string containerName = ContainerTargets.FindContainerName(key);

            if (string.IsNullOrEmpty(containerName))
            {
                reason = key + " のコンテナが起動していません。"
                    + "container\\E2E\\1_PublishIdP.ps1 → 2_DockerComposeUp.bat で建ててください（#284 / #340）。";
                return null;
            }

            List<string> env = ContainerTargets.ReadEnv(containerName);

            if (env == null || env.Count == 0)
            {
                reason = containerName + " の環境変数を読めませんでした（docker inspect）。";
                return null;
            }

            TargetInfo target = new TargetInfo()
            {
                Key = key,
                DisplayName = ContainerTargets.DisplayNameOf(key),
                Enabled = true,
                // **コンテナは接尾辞を使わない**（自分のストアを持つ。#260 と同じ考え方）。
                TestUserSuffix = "",
                ConfigPath = configPath
            };

            // **compose の環境変数を重ねる。** **BaseUrl もここから決まる**
            //   （`OAuth2AuthorizationServerEndpointsRootURI`）。**テストに URL を書かない。**
            target.Config.Overlay(env);

            return target;
        }

        /// <summary>画面・報告に出す名前</summary>
        /// <param name="key">upstream / upstream2 / downstream</param>
        /// <returns>名前</returns>
        private static string DisplayNameOf(string key)
        {
            if (key == ContainerTargets.UpstreamKey)
            {
                return "上流コンテナ";
            }

            if (key == ContainerTargets.Upstream2Key)
            {
                return "2 つ目の上流コンテナ";
            }

            if (key == ContainerTargets.StsOnlyKey)
            {
                return "STS 専用モードの上流コンテナ";
            }

            if (key == ContainerTargets.StsLdapKey)
            {
                return "STS 専用モード（LDAP）の上流コンテナ";
            }

            return "下流コンテナ";
        }

        /// <summary>compose のラベルから、コンテナ名を引く</summary>
        /// <param name="service">サービス名（upstream / downstream）</param>
        /// <returns>コンテナ名。無ければ null</returns>
        /// <remarks>
        /// **名前（`mpas-e2e-upstream-1`）を直書きしない。**
        /// **compose が付けるラベルで引く**ので、プロジェクト名の付け方が変わっても動く。
        /// </remarks>
        private static string FindContainerName(string service)
        {
            string output = ContainerTargets.RunDocker(
                "ps",
                "--filter", "label=com.docker.compose.project=" + ContainerTargets.ComposeProject,
                "--filter", "label=com.docker.compose.service=" + service,
                "--format", "{{.Names}}");

            if (string.IsNullOrEmpty(output))
            {
                return null;
            }

            string[] names = output.Split(
                new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);

            return (names.Length == 0) ? null : names[0].Trim();
        }

        /// <summary>compose のサービスの環境変数を読む（MPAS でないコンテナ。#470）</summary>
        /// <param name="service">サービス名（keycloak など）</param>
        /// <returns>`KEY=VALUE` の列。起動していない・読めなければ null</returns>
        /// <remarks>
        /// **テストに秘密を書かない**（`14_TESTING.md` 9 節）ので、**稼働中のコンテナの環境変数から読む**（Keycloak の管理者のパスワードなど）。
        /// </remarks>
        internal static List<string> ServiceEnv(string service)
        {
            string containerName = ContainerTargets.FindContainerName(service);

            return string.IsNullOrEmpty(containerName) ? null : ContainerTargets.ReadEnv(containerName);
        }

        /// <summary>コンテナの環境変数を読む</summary>
        /// <param name="containerName">コンテナ名</param>
        /// <returns>`KEY=VALUE` の列。読めなければ null</returns>
        private static List<string> ReadEnv(string containerName)
        {
            string json = ContainerTargets.RunDocker(
                "inspect", containerName, "--format", "{{json .Config.Env}}");

            if (string.IsNullOrEmpty(json))
            {
                return null;
            }

            try
            {
                List<string> entries = new List<string>();

                using (JsonDocument doc = JsonDocument.Parse(json))
                {
                    foreach (JsonElement item in doc.RootElement.EnumerateArray())
                    {
                        entries.Add(item.GetString());
                    }
                }

                return entries;
            }
            catch (JsonException)
            {
                return null;
            }
        }

        /// <summary>docker を叩いて標準出力を返す（失敗したら null）</summary>
        /// <param name="arguments">引数（1 つずつ渡す）</param>
        /// <returns>標準出力。失敗したら null</returns>
        /// <remarks>
        /// **docker が無い環境でも落とさない。** 読めなければ Skip の理由にする。
        ///
        /// **引数は `ArgumentList` で 1 つずつ渡す。**
        /// **1 本の文字列にすると、`{{json .Config.Env}}` が空白で割れる**（実測。#284）。
        /// </remarks>
        private static string RunDocker(params string[] arguments)
        {
            try
            {
                ProcessStartInfo info = new ProcessStartInfo("docker")
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };

                foreach (string argument in arguments)
                {
                    info.ArgumentList.Add(argument);
                }

                using (Process process = Process.Start(info))
                {
                    string output = process.StandardOutput.ReadToEnd();
                    process.StandardError.ReadToEnd();

                    if (!process.WaitForExit(30000))
                    {
                        return null;
                    }

                    return (process.ExitCode == 0) ? output : null;
                }
            }
            catch (Exception)
            {
                return null;
            }
        }
    }
}
