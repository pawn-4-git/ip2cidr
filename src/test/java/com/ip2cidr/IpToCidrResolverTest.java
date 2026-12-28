package com.ip2cidr;

import com.ip2cidr.model.Cidr;
import com.ip2cidr.model.WhoisCidrInfo;
import com.ip2cidr.whois.WhoisException;
import com.ip2cidr.whois.WhoisExecutor;
import com.ip2cidr.whois.WhoisParser;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class IpToCidrResolverTest {

        @Test
        void testReuseDetectedCidrAndRateLimitOnlyOnActualWhoisQueries() {
                List<String> executedQueries = new ArrayList<>();
                List<Duration> sleepDurations = new ArrayList<>();

                WhoisExecutor mockExecutor = ip -> {
                        executedQueries.add(ip);
                        if (ip.startsWith("192.0.2.")) {
                                return """
                                                CIDR: 192.0.2.0/24
                                                NetName: TEST-NET-1
                                                OrgName: Example Org 1
                                                Country: JP
                                                """;
                        } else if (ip.startsWith("198.51.100.")) {
                                return """
                                                inetnum: 198.51.100.0 - 198.51.100.255
                                                netname: TEST-NET-2
                                                descr: Example Org 2
                                                country: US
                                                """;
                        } else if (ip.startsWith("2001:db8:")) {
                                return """
                                                inet6num: 2001:db8::/32
                                                netname: IPV6-DOC-NET
                                                descr: IPv6 Example Org
                                                country: JP
                                                """;
                        }
                        throw new IllegalArgumentException("Unexpected IP: " + ip);
                };

                IpToCidrResolver resolver = new IpToCidrResolver(
                                mockExecutor,
                                new WhoisParser(),
                                Duration.ofSeconds(5),
                                sleepDurations::add);

                // 入力リスト（順不同で渡しても、最初にIPアドレスの数値昇順に並び替えられてから処理される）:
                // ソート後:
                // 1. 192.0.2.1 -> 初回whois実行（待機なし） -> 192.0.2.0/24 検出
                // 2. 192.0.2.50 -> 直前の 192.0.2.0/24 に含まれるためwhoisスキップ・0.5秒待機
                // 3. 192.0.2.200 -> 直前の 192.0.2.0/24 に含まれるためwhoisスキップ・0.5秒待機
                // 4. 198.51.100.10 -> 未検出のため5秒待機後にwhois実行 -> 198.51.100.0/24 検出
                // 5. 198.51.100.99 -> 直前の 198.51.100.0/24 に含まれるためwhoisスキップ・0.5秒待機
                // 6. 2001:db8::1 -> 未検出のため5秒待機後にwhois実行 -> 2001:db8::/32 検出
                // 7. 2001:db8:abcd::2 -> 直前の 2001:db8::/32 に含まれるためwhoisスキップ・0.5秒待機
                List<WhoisCidrInfo> results = resolver.resolve(
                                "2001:db8:abcd::2",
                                "198.51.100.99",
                                "192.0.2.200",
                                "192.0.2.1",
                                "198.51.100.10",
                                "2001:db8::1",
                                "192.0.2.50");

                // ソート順の先頭IP（192.0.2.1, 198.51.100.10, 2001:db8::1）に対してのみwhoisコマンドが3回実行されていること
                assertEquals(List.of("192.0.2.1", "198.51.100.10", "2001:db8::1"), executedQueries);

                // キャッシュヒット時は0.5秒待機、新規whois実行時は5秒待機が発生していること
                assertEquals(
                                List.of(
                                                Duration.ofMillis(500),
                                                Duration.ofMillis(500),
                                                Duration.ofSeconds(5),
                                                Duration.ofMillis(500),
                                                Duration.ofSeconds(5),
                                                Duration.ofMillis(500)),
                                sleepDurations);

                // 結果は3つのCIDRクラスに集約されていること
                assertEquals(3, results.size());

                WhoisCidrInfo first = results.get(0);
                assertEquals(new Cidr("192.0.2.0", 24), first.getCidr());
                assertEquals(List.of("192.0.2.1", "192.0.2.50", "192.0.2.200"), first.getMatchedIpAddresses());
                assertEquals("JP", first.getCountry());
                assertEquals("Example Org 1", first.getRegistrant());

                WhoisCidrInfo second = results.get(1);
                assertEquals(new Cidr("198.51.100.0", 24), second.getCidr());
                assertEquals(List.of("198.51.100.10", "198.51.100.99"), second.getMatchedIpAddresses());
                assertEquals("US", second.getCountry());
                assertEquals("Example Org 2", second.getRegistrant());

                WhoisCidrInfo third = results.get(2);
                assertEquals(List.of("2001:db8::1", "2001:db8:abcd::2"), third.getMatchedIpAddresses());
                assertEquals("JP", third.getCountry());
                assertEquals("IPv6 Example Org", third.getRegistrant());
        }

        @Test
        void testRateLimitCooldownWaitOneMinuteAndRetry() {
                List<Duration> sleepDurations = new ArrayList<>();
                int[] attempts = { 0 };

                WhoisExecutor mockExecutor = ip -> {
                        attempts[0]++;
                        if (attempts[0] == 1) {
                                return """
                                                %ERROR:201: access denied
                                                % Query rate limit exceeded
                                                """;
                        }
                        return """
                                        CIDR: 203.0.113.0/24
                                        NetName: RETRY-SUCCESS-NET
                                        OrgName: Retry Success Org
                                        Country: JP
                                        """;
                };

                IpToCidrResolver resolver = new IpToCidrResolver(
                                mockExecutor,
                                new WhoisParser(),
                                Duration.ofSeconds(5),
                                sleepDurations::add);

                PrintStream originalOut = System.out;
                ByteArrayOutputStream capturedOut = new ByteArrayOutputStream();
                List<WhoisCidrInfo> results;
                try {
                        System.setOut(new PrintStream(capturedOut, true, StandardCharsets.UTF_8));
                        results = resolver.resolve("203.0.113.5");
                } finally {
                        System.setOut(originalOut);
                }
                String stdout = capturedOut.toString(StandardCharsets.UTF_8);
                System.out.print(stdout);

                // 1回目でレートリミットになり、初回8分（480秒）待機して2回目で成功すること
                assertEquals(2, attempts[0]);
                assertEquals(List.of(Duration.ofMinutes(8)), sleepDurations);
                assertEquals(1, results.size());
                assertEquals(new Cidr("203.0.113.0", 24), results.getFirst().getCidr());
                assertEquals("Retry Success Org", results.getFirst().getRegistrant());
                assertEquals(10, IpToCidrResolver.DEFAULT_MAX_RATE_LIMIT_RETRIES);
                assertTrue(stdout.contains("[WHOIS] Starting resolution for 1 IP address(es)"));
                assertTrue(stdout.contains("[WHOIS] [1/1] Querying whois for 203.0.113.5..."));
                assertTrue(stdout.contains(
                                "[WHOIS] [WARN] Rate limit detected for IP 203.0.113.5. Waiting 480 seconds before retry (1/10)..."));
                assertTrue(stdout.contains("[WHOIS] [1/1] 203.0.113.5 -> Resolved CIDR: 203.0.113.0/24"));
                assertTrue(stdout.contains("[WHOIS] Completed resolution:"));
        }

        @Test
        void testConstructorsAndValidation() {
                IpToCidrResolver defaultResolver = new IpToCidrResolver();
                assertNotNull(defaultResolver);

                IpToCidrResolver sourceResolver = new IpToCidrResolver(WhoisParser.CidrSource.INETNUM);
                assertNotNull(sourceResolver);

                WhoisExecutor dummyExec = ip -> "CIDR: 192.0.2.0/24";
                IpToCidrResolver customExecResolver = new IpToCidrResolver(dummyExec, Duration.ofMillis(1));
                assertNotNull(customExecResolver);
                // 2引数コンストラクタ内のデフォルトSleeperラムダを実行（1ms待機）
                assertEquals(1, customExecResolver.resolve("192.0.2.1", "198.51.100.1").size());

                // デフォルトコンストラクタ内のSleeperラムダもリフレクション経由で1ms実行して検証
                assertDoesNotThrow(() -> {
                        var m = IpToCidrResolver.class.getDeclaredMethod("lambda$new$0", Duration.class);
                        m.setAccessible(true);
                        m.invoke(null, Duration.ofMillis(1));
                });

                IpToCidrResolver sixArgResolver = new IpToCidrResolver(
                                dummyExec,
                                new WhoisParser(),
                                Duration.ZERO,
                                Duration.ZERO,
                                1,
                                d -> {
                                });
                assertNotNull(sixArgResolver);

                assertThrows(IllegalArgumentException.class, () -> new IpToCidrResolver(
                                dummyExec, new WhoisParser(), Duration.ofSeconds(-1), Duration.ZERO, Duration.ZERO, 1,
                                d -> {
                                }));
                assertThrows(IllegalArgumentException.class, () -> new IpToCidrResolver(
                                dummyExec, new WhoisParser(), Duration.ZERO, Duration.ofMillis(-1), Duration.ZERO, 1,
                                d -> {
                                }));
                assertThrows(IllegalArgumentException.class, () -> new IpToCidrResolver(
                                dummyExec, new WhoisParser(), Duration.ZERO, Duration.ZERO, Duration.ofSeconds(-1), 1,
                                d -> {
                                }));
                assertThrows(IllegalArgumentException.class, () -> new IpToCidrResolver(
                                dummyExec, new WhoisParser(), Duration.ZERO, Duration.ZERO, Duration.ZERO, -1, d -> {
                                }));
                assertThrows(IllegalArgumentException.class, () -> new IpToCidrResolver(
                                dummyExec, new WhoisParser(), Duration.ZERO, Duration.ZERO, Duration.ZERO, 1,
                                Duration.ofSeconds(-1), Duration.ofSeconds(60), Duration.ofSeconds(5),
                                d -> {
                                }, Clock.systemUTC()));
                assertThrows(IllegalArgumentException.class, () -> new IpToCidrResolver(
                                dummyExec, new WhoisParser(), Duration.ZERO, Duration.ZERO, Duration.ZERO, 1,
                                Duration.ofSeconds(1), Duration.ofSeconds(-1), Duration.ofSeconds(5),
                                d -> {
                                }, Clock.systemUTC()));
                assertThrows(IllegalArgumentException.class, () -> new IpToCidrResolver(
                                dummyExec, new WhoisParser(), Duration.ZERO, Duration.ZERO, Duration.ZERO, 1,
                                Duration.ofSeconds(1), Duration.ofSeconds(60), Duration.ofSeconds(-1),
                                d -> {
                                }, Clock.systemUTC()));
        }

        @Test
        void testEmptyAndBlankInputs() {
                IpToCidrResolver resolver = new IpToCidrResolver(ip -> "CIDR: 192.0.2.0/24", Duration.ZERO);

                assertTrue(resolver.resolve((String[]) null).isEmpty());
                assertTrue(resolver.resolve(new String[0]).isEmpty());
                assertTrue(resolver.resolve((Collection<String>) null).isEmpty());
                assertTrue(resolver.resolve(List.of()).isEmpty());
                assertTrue(resolver.resolve(Arrays.asList(null, "", "   ")).isEmpty());
        }

        @Test
        void testCacheLookupAcrossCallsAndClearCache() {
                WhoisExecutor mockExecutor = ip -> {
                        if (ip.equals("10.0.0.1")) {
                                return "CIDR: 10.0.0.0/24\nOrgName: Specific 10 Net";
                        } else if (ip.equals("10.1.0.1")) {
                                return "CIDR: 10.0.0.0/8\nOrgName: Broad 10 Net";
                        } else if (ip.equals("192.0.2.1")) {
                                return "CIDR: 192.0.2.0/24\nOrgName: Specific Net";
                        } else if (ip.equals("172.16.0.1")) {
                                // わざと既にキャッシュ済みのCIDRを返すケース（existingByCidr != null 分岐の検証）
                                return "CIDR: 192.0.2.0/24\nOrgName: Specific Net";
                        }
                        return "CIDR: 203.0.113.0/24";
                };

                IpToCidrResolver resolver = new IpToCidrResolver(
                                mockExecutor,
                                new WhoisParser(),
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ZERO,
                                1,
                                d -> {
                                });

                // 1回目の呼び出しで 10.0.0.0/24, 10.0.0.0/8, 192.0.2.0/24 をキャッシュに登録（lastResolvedEntry は
                // 192.0.2.0/24）
                resolver.resolve("10.0.0.1", "10.1.0.1", "192.0.2.1");
                assertEquals(3, resolver.getCachedResults().size());

                // 2回目の呼び出しで 10.0.0.2 を解決 -> findContainingEntry で 10.0.0.0/24 と 10.0.0.0/8
                // の両方に包含されるが、
                // よりプレフィックス長が長い 10.0.0.0/24 が優先されること（24 > -1 が true、8 > 24 が false の両分岐を通過）
                // さらに 172.16.0.1 は whois 結果が既存CIDR (192.0.2.0/24) と一致し existingByCidr に統合される
                List<WhoisCidrInfo> secondBatch = resolver.resolve("10.0.0.2", "172.16.0.1");
                assertEquals(2, secondBatch.size());
                assertEquals(new Cidr("10.0.0.0", 24), secondBatch.get(0).getCidr());
                assertEquals(List.of("10.0.0.1", "10.0.0.2"), secondBatch.get(0).getMatchedIpAddresses());
                assertEquals(List.of("192.0.2.1", "172.16.0.1"), secondBatch.get(1).getMatchedIpAddresses());

                resolver.clearCache();
                assertTrue(resolver.getCachedResults().isEmpty());
        }

        @Test
        void testRetryExhaustionOnRateLimitAndWhoisException() {
                // 1. レートリミット応答がリトライ上限を超えて継続する場合 -> 例外を投げず失敗エントリを返し、未解決IPをログ出力すること
                IpToCidrResolver rateLimitedResolver = new IpToCidrResolver(
                                ip -> "% Query rate limit exceeded",
                                new WhoisParser(),
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ofMillis(1),
                                2,
                                d -> {
                                });

                PrintStream originalOut = System.out;
                ByteArrayOutputStream capturedOut = new ByteArrayOutputStream();
                List<WhoisCidrInfo> rateLimitedResults;
                try {
                        System.setOut(new PrintStream(capturedOut, true, StandardCharsets.UTF_8));
                        rateLimitedResults = rateLimitedResolver.resolve("192.0.2.1");
                } finally {
                        System.setOut(originalOut);
                }
                String stdout = capturedOut.toString(StandardCharsets.UTF_8);

                assertEquals(1, rateLimitedResults.size());
                assertFalse(rateLimitedResults.getFirst().isSuccess());
                assertNull(rateLimitedResults.getFirst().getCidr());
                assertEquals(List.of("192.0.2.1"), rateLimitedResults.getFirst().getMatchedIpAddresses());
                assertTrue(rateLimitedResolver.getCachedResults().isEmpty());
                assertTrue(stdout.contains("Rate limit persisted after 2 retries"));
                assertTrue(stdout.contains("[WHOIS] [WARN] Unresolved IP address(es) (1): 192.0.2.1"));

                // 2. WhoisException が1回目に発生し、2回目で成功する場合
                int[] count = { 0 };
                IpToCidrResolver recoveringResolver = new IpToCidrResolver(
                                ip -> {
                                        if (++count[0] == 1) {
                                                throw new WhoisException("Temporary failure");
                                        }
                                        return "CIDR: 192.0.2.0/24\nOrgName: Recovered Org";
                                },
                                new WhoisParser(),
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ofMillis(1),
                                2,
                                d -> {
                                });
                List<WhoisCidrInfo> recovered = recoveringResolver.resolve("192.0.2.1");
                assertEquals(1, recovered.size());
                assertTrue(recovered.getFirst().isSuccess());
                assertEquals("Recovered Org", recovered.getFirst().getRegistrant());

                // 3. WhoisException がリトライ上限を超えて発生し続ける場合 -> 例外を投げず失敗エントリを返すこと
                IpToCidrResolver failingResolver = new IpToCidrResolver(
                                ip -> {
                                        throw new WhoisException("Persistent failure");
                                },
                                new WhoisParser(),
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ofMillis(1),
                                1,
                                d -> {
                                });
                List<WhoisCidrInfo> failedResults = failingResolver.resolve("192.0.2.1");
                assertEquals(1, failedResults.size());
                assertFalse(failedResults.getFirst().isSuccess());
                assertNull(failedResults.getFirst().getCidr());
                assertEquals(List.of("192.0.2.1"), failedResults.getFirst().getMatchedIpAddresses());
        }

        @Test
        void testPartialResolutionOnRateLimitReturnsResolvedAndFailedEntriesAndLogsUnresolvedIps() {
                List<String> executedQueries = new ArrayList<>();
                WhoisExecutor mockExecutor = ip -> {
                        executedQueries.add(ip);
                        if (ip.startsWith("192.0.2.")) {
                                return """
                                                CIDR: 192.0.2.0/24
                                                NetName: TEST-NET-1
                                                OrgName: Example Org 1
                                                Country: JP
                                                """;
                        }
                        return "% Query rate limit exceeded";
                };

                IpToCidrResolver resolver = new IpToCidrResolver(
                                mockExecutor,
                                new WhoisParser(),
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ofMillis(1),
                                1,
                                d -> {
                                });

                PrintStream originalOut = System.out;
                ByteArrayOutputStream capturedOut = new ByteArrayOutputStream();
                List<WhoisCidrInfo> results;
                try {
                        System.setOut(new PrintStream(capturedOut, true, StandardCharsets.UTF_8));
                        results = resolver.resolve("203.0.113.5", "192.0.2.1", "198.51.100.10", "192.0.2.50");
                } finally {
                        System.setOut(originalOut);
                }
                String stdout = capturedOut.toString(StandardCharsets.UTF_8);

                // 192.0.2.1(成功), 192.0.2.50(キャッシュヒット) -> 198.51.100.10(レートリミット失敗) -> 203.0.113.5(未実行)
                assertEquals(List.of("192.0.2.1", "198.51.100.10", "198.51.100.10"), executedQueries);
                assertEquals(3, results.size());

                // 1件目: 解決済みのCIDR（成功フラグ true）
                WhoisCidrInfo resolved = results.get(0);
                assertTrue(resolved.isSuccess());
                assertEquals(new Cidr("192.0.2.0", 24), resolved.getCidr());
                assertEquals(List.of("192.0.2.1", "192.0.2.50"), resolved.getMatchedIpAddresses());

                // 2件目・3件目: 未解決のIPアドレス（成功フラグ false）
                WhoisCidrInfo failed1 = results.get(1);
                assertFalse(failed1.isSuccess());
                assertNull(failed1.getCidr());
                assertEquals(List.of("198.51.100.10"), failed1.getMatchedIpAddresses());

                WhoisCidrInfo failed2 = results.get(2);
                assertFalse(failed2.isSuccess());
                assertNull(failed2.getCidr());
                assertEquals(List.of("203.0.113.5"), failed2.getMatchedIpAddresses());

                // キャッシュには成功分のみ登録されていること
                assertEquals(1, resolver.getCachedResults().size());

                // 未解決IPアドレスがログ出力されていること
                assertTrue(stdout.contains("[WHOIS] [ERROR] Failed to resolve IP 198.51.100.10"));
                assertTrue(stdout.contains("[WHOIS] [WARN] Unresolved IP address(es) (2): 198.51.100.10, 203.0.113.5"));
                assertTrue(stdout.contains(
                                "[WHOIS] Completed resolution with errors: 2/4 IP address(es) resolved into 1 CIDR block(s), 2 IP address(es) unresolved."));
        }

        @Test
        void testSleepInterruptedThrowsWhoisException() {
                IpToCidrResolver resolver = new IpToCidrResolver(
                                ip -> "CIDR: 192.0.2.0/24",
                                new WhoisParser(),
                                Duration.ofSeconds(1),
                                Duration.ofMillis(100),
                                Duration.ofSeconds(1),
                                1,
                                d -> {
                                        throw new InterruptedException("sleep interrupted");
                                });

                try {
                        WhoisException ex = assertThrows(
                                        WhoisException.class,
                                        () -> resolver.resolve("192.0.2.1", "192.0.2.2"));
                        assertTrue(ex.getMessage().contains("Interrupted while waiting for whois rate limit"));
                        assertTrue(Thread.currentThread().isInterrupted());
                } finally {
                        Thread.interrupted(); // テストスレッドの割り込み状態をクリア
                }
        }

        @Test
        void testConsecutiveWhoisAddsIncrementalDelayAndResetsOnCacheHit() {
                List<Duration> sleepDurations = new ArrayList<>();
                WhoisExecutor mockExecutor = ip -> {
                        if (ip.startsWith("10.0.1.")) {
                                return "CIDR: 10.0.1.0/24\nOrgName: Net 1";
                        } else if (ip.startsWith("10.0.2.")) {
                                return "CIDR: 10.0.2.0/24\nOrgName: Net 2";
                        } else if (ip.startsWith("10.0.3.")) {
                                return "CIDR: 10.0.3.0/24\nOrgName: Net 3";
                        } else if (ip.startsWith("10.0.4.")) {
                                return "CIDR: 10.0.4.0/24\nOrgName: Net 4";
                        }
                        return "CIDR: 10.0.5.0/24\nOrgName: Net 5";
                };

                // ベース5秒、連続加算+1秒、上限7秒
                IpToCidrResolver resolver = new IpToCidrResolver(
                                mockExecutor,
                                new WhoisParser(),
                                Duration.ofSeconds(5),
                                Duration.ofMillis(500),
                                Duration.ofMinutes(1),
                                2,
                                Duration.ofSeconds(1),
                                Duration.ofSeconds(7),
                                Duration.ofSeconds(5),
                                sleepDurations::add,
                                Clock.systemUTC());

                // 10.0.1.1 (0s) -> 10.0.2.1 (5+1=6s) -> 10.0.3.1 (5+2=7s) -> 10.0.4.1 (上限7s)
                // -> 10.0.4.2 (キャッシュヒット0.5s・連続カウントリセット) -> 10.0.5.1 (ベース5s)
                List<WhoisCidrInfo> results = resolver.resolve(
                                "10.0.1.1",
                                "10.0.2.1",
                                "10.0.3.1",
                                "10.0.4.1",
                                "10.0.4.2",
                                "10.0.5.1");

                assertEquals(5, results.size());
                assertEquals(
                                List.of(
                                                Duration.ofSeconds(6),
                                                Duration.ofSeconds(7),
                                                Duration.ofSeconds(7),
                                                Duration.ofMillis(500),
                                                Duration.ofSeconds(5)),
                                sleepDurations);
        }

        @Test
        void testAdaptiveIntervalAdjustmentFromElapsedTimeOnRateLimit() {
                List<Duration> sleepDurations = new ArrayList<>();
                AtomicReference<Instant> currentTime = new AtomicReference<>(Instant.parse("2026-01-01T00:00:00Z"));
                Clock mutableClock = new Clock() {
                        @Override
                        public java.time.ZoneId getZone() {
                                return ZoneOffset.UTC;
                        }

                        @Override
                        public Clock withZone(java.time.ZoneId zone) {
                                return this;
                        }

                        @Override
                        public Instant instant() {
                                return currentTime.get();
                        }
                };

                IpToCidrResolver.Sleeper advancingSleeper = duration -> {
                        sleepDurations.add(duration);
                        currentTime.set(currentTime.get().plus(duration));
                };

                int[] fourthIpAttempts = { 0 };
                WhoisExecutor mockExecutor = ip -> {
                        if (ip.startsWith("10.1.0.")) {
                                return "CIDR: 10.1.0.0/24\nOrgName: Net 1";
                        } else if (ip.startsWith("10.2.0.")) {
                                return "CIDR: 10.2.0.0/24\nOrgName: Net 2";
                        } else if (ip.startsWith("10.3.0.")) {
                                return "CIDR: 10.3.0.0/24\nOrgName: Net 3";
                        } else if (ip.startsWith("10.4.0.")) {
                                if (++fourthIpAttempts[0] == 1) {
                                        return "% Query rate limit exceeded";
                                }
                                return "CIDR: 10.4.0.0/24\nOrgName: Net 4";
                        }
                        return "CIDR: 10.5.0.0/24\nOrgName: Net 5";
                };

                IpToCidrResolver resolver = new IpToCidrResolver(
                                mockExecutor,
                                new WhoisParser(),
                                Duration.ofSeconds(5),
                                Duration.ofMillis(500),
                                Duration.ofMinutes(1),
                                3,
                                Duration.ofSeconds(1),
                                Duration.ofSeconds(60),
                                Duration.ofSeconds(5),
                                advancingSleeper,
                                mutableClock);

                PrintStream originalOut = System.out;
                ByteArrayOutputStream capturedOut = new ByteArrayOutputStream();
                List<WhoisCidrInfo> results;
                try {
                        System.setOut(new PrintStream(capturedOut, true, StandardCharsets.UTF_8));
                        // 1. 10.1.0.1 (t=0s, ok)
                        // 2. 10.2.0.1 (wait 6s -> t=6s, ok)
                        // 3. 10.3.0.1 (wait 7s -> t=13s, ok)
                        // 4. 10.4.0.1 (wait 8s -> t=21s, rate limit! elapsed=21s, queries=4 -> avg=7s, 1.5x=10.5s, cache=0.75s)
                        //    -> cooldown 60s -> retry ok
                        // 5. 10.4.0.2 (キャッシュヒット -> 調整後の0.75s待機、連続カウントリセット)
                        // 6. 10.5.0.1 (調整後のベース10.5s待機 -> ok)
                        results = resolver.resolve(
                                        "10.1.0.1",
                                        "10.2.0.1",
                                        "10.3.0.1",
                                        "10.4.0.1",
                                        "10.4.0.2",
                                        "10.5.0.1");
                } finally {
                        System.setOut(originalOut);
                }
                String stdout = capturedOut.toString(StandardCharsets.UTF_8);

                assertEquals(5, results.size());
                assertEquals(Duration.ofMillis(10_500), resolver.getCurrentRateLimitInterval());
                assertEquals(Duration.ofMillis(750), resolver.getCurrentCacheHitInterval());
                assertEquals(
                                List.of(
                                                Duration.ofSeconds(6),
                                                Duration.ofSeconds(7),
                                                Duration.ofSeconds(8),
                                                Duration.ofMinutes(8),
                                                Duration.ofMillis(750),
                                                Duration.ofMillis(10_500)),
                                sleepDurations);
                assertTrue(stdout.contains("Adjusted intervals after rate limit on 10.4.0.1 (elapsed: 21s, queries: 4)"));
                assertTrue(stdout.contains("whois interval: 10.50 second(s), cache-hit interval: 0.75 second(s)"));

                // clearCache() で待機時間も初期値（5秒 / 0.5秒）へリセットされること
                resolver.clearCache();
                assertEquals(Duration.ofSeconds(5), resolver.getCurrentRateLimitInterval());
                assertEquals(Duration.ofMillis(500), resolver.getCurrentCacheHitInterval());
        }

        @Test
        void testProgressiveCooldownBackoffOnRepeatedRateLimits() {
                List<Duration> sleepDurations = new ArrayList<>();
                int[] attempts = { 0 };

                WhoisExecutor mockExecutor = ip -> {
                        if (++attempts[0] <= 6) {
                                return "% Query rate limit exceeded";
                        }
                        return "CIDR: 203.0.113.0/24\nOrgName: Recovered After Backoff";
                };

                IpToCidrResolver resolver = new IpToCidrResolver(
                                mockExecutor,
                                new WhoisParser(),
                                Duration.ofSeconds(5),
                                Duration.ofMillis(500),
                                Duration.ofMinutes(1),
                                10,
                                sleepDurations::add);

                List<WhoisCidrInfo> results = resolver.resolve("203.0.113.10");

                assertEquals(1, results.size());
                assertTrue(results.getFirst().isSuccess());
                assertEquals("Recovered After Backoff", results.getFirst().getRegistrant());
                // クールダウンが 初回8分 -> 2回目2分 -> 3回目4分 -> 4回目8分 -> 5回目10分(上限) -> 6回目10分(上限) と推移すること
                assertEquals(
                                List.of(
                                                Duration.ofMinutes(8),
                                                Duration.ofMinutes(2),
                                                Duration.ofMinutes(4),
                                                Duration.ofMinutes(8),
                                                Duration.ofMinutes(10),
                                                Duration.ofMinutes(10)),
                                sleepDurations);
        }

        @Test
        void testResolveDomainsSubdomainsMixedIpsAndDnsFailures() {
                List<String> executedQueries = new ArrayList<>();
                WhoisExecutor mockExecutor = ip -> {
                        executedQueries.add(ip);
                        if (ip.startsWith("192.0.2.")) {
                                return "CIDR: 192.0.2.0/24\nOrgName: Example Org\nCountry: JP";
                        }
                        if (ip.startsWith("2001:db8:")) {
                                return "inet6num: 2001:db8::/32\norg-name: Example v6\ncountry: JP";
                        }
                        return "CIDR: 198.51.100.0/24\nOrgName: Direct IP Org\nCountry: US";
                };

                IpToCidrResolver.DomainResolver mockDomainResolver = domain -> switch (domain) {
                        case "example.com" -> List.of(
                                        InetAddress.getByAddress(new byte[] { (byte) 192, 0, 2, 10 }),
                                        InetAddress.getByAddress(new byte[] { (byte) 192, 0, 2, 20 }));
                        case "sub.example.com" -> List.of(
                                        InetAddress.getByAddress(new byte[] { (byte) 192, 0, 2, 10 }),
                                        InetAddress.getByAddress(new byte[] {
                                                        0x20, 0x01, 0x0d, (byte) 0xb8, 0, 0, 0, 0,
                                                        0, 0, 0, 0, 0, 0, 0, 1 }));
                        case "empty.example.com" -> List.of();
                        case "missing.example.com" -> throw new UnknownHostException("NXDOMAIN");
                        default -> throw new UnknownHostException(domain);
                };

                IpToCidrResolver resolver = new IpToCidrResolver(
                                mockExecutor,
                                new WhoisParser(),
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ZERO,
                                0,
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ZERO,
                                d -> {
                                },
                                Clock.systemUTC(),
                                mockDomainResolver);

                PrintStream originalOut = System.out;
                ByteArrayOutputStream capturedOut = new ByteArrayOutputStream();
                List<WhoisCidrInfo> results;
                try {
                        System.setOut(new PrintStream(capturedOut, true, StandardCharsets.UTF_8));
                        results = resolver.resolve(
                                        "example.com",
                                        "sub.example.com",
                                        "missing.example.com",
                                        "empty.example.com",
                                        "198.51.100.5");
                } finally {
                        System.setOut(originalOut);
                }
                String stdout = capturedOut.toString(StandardCharsets.UTF_8);

                // 名前解決に失敗したドメインはログ出力され、結果には含まれないこと
                assertTrue(stdout.contains("[DNS] [WARN] Failed to resolve domain missing.example.com (NXDOMAIN). Skipping."));
                assertTrue(stdout.contains("[DNS] [WARN] No IP addresses found for domain empty.example.com. Skipping."));
                assertTrue(stdout.contains("[DNS] Resolved domain example.com -> 192.0.2.10, 192.0.2.20"));
                assertTrue(stdout.contains("[DNS] Resolved domain sub.example.com -> 192.0.2.10, 2001:db8:0:0:0:0:0:1"));

                // 3つのCIDR（192.0.2.0/24, 198.51.100.0/24, 2001:db8::/32）に集約されること
                assertEquals(3, results.size());
                assertEquals(List.of("192.0.2.10", "198.51.100.5", "2001:db8:0:0:0:0:0:1"), executedQueries);

                WhoisCidrInfo v4DomainInfo = results.get(0);
                assertEquals("192.0.2.0/24", v4DomainInfo.getCidr().toString());
                assertEquals(List.of("192.0.2.10", "192.0.2.20"), v4DomainInfo.getMatchedIpAddresses());
                assertEquals(List.of("example.com", "sub.example.com"), v4DomainInfo.getMatchedDomains());
                assertEquals(List.of("example.com", "sub.example.com"), v4DomainInfo.getMatchedDomains("192.0.2.10"));
                assertEquals(List.of("example.com"), v4DomainInfo.getMatchedDomains("192.0.2.20"));

                WhoisCidrInfo directIpInfo = results.get(1);
                assertEquals("198.51.100.0/24", directIpInfo.getCidr().toString());
                assertEquals(List.of("198.51.100.5"), directIpInfo.getMatchedIpAddresses());
                assertTrue(directIpInfo.getMatchedDomains().isEmpty());

                WhoisCidrInfo v6DomainInfo = results.get(2);
                assertEquals("2001:db8:0:0:0:0:0:0/32", v6DomainInfo.getCidr().toString());
                assertEquals(List.of("sub.example.com"), v6DomainInfo.getMatchedDomains());
        }

        @Test
        void testAllDomainsFailReturnsEmptyList() {
                IpToCidrResolver.DomainResolver failingResolver = domain -> {
                        throw new UnknownHostException("NXDOMAIN");
                };
                IpToCidrResolver resolver = new IpToCidrResolver(
                                ip -> {
                                        throw new AssertionError("whois should not be called");
                                },
                                new WhoisParser(),
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ZERO,
                                0,
                                Duration.ZERO,
                                Duration.ZERO,
                                Duration.ZERO,
                                d -> {
                                },
                                Clock.systemUTC(),
                                failingResolver);

                List<WhoisCidrInfo> results = resolver.resolve("nonexistent.example.com");
                assertTrue(results.isEmpty());
        }
}
