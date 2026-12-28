package com.ip2cidr.model;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * whois検索結果から抽出・整理されたCIDR単位の情報クラス。
 * 同一のCIDR領域に含まれる複数の入力IPアドレスは、この1つのインスタンスにまとめられます。
 */
public class WhoisCidrInfo {

    private final boolean success;
    private final Cidr cidr;
    private final List<Cidr> allCidrs;
    private final String ipRange;
    private final Cidr inetnumCidr;
    private final Cidr routeCidr;
    private final String inetnumIpRange;
    private final String routeIpRange;
    private final Set<String> matchedIpAddresses;
    private final Map<String, Set<String>> ipDomains;
    private final String country;
    private final String registrant;
    private final String netName;
    private final List<String> descriptions;
    private final List<String> adminContacts;
    private final List<String> techContacts;
    private final List<String> abuseContacts;
    private final String rawWhoisOutput;

    public WhoisCidrInfo(
            Cidr cidr,
            List<Cidr> allCidrs,
            String ipRange,
            List<String> matchedIpAddresses,
            String country,
            String registrant,
            String netName,
            List<String> descriptions,
            List<String> adminContacts,
            List<String> techContacts,
            List<String> abuseContacts,
            String rawWhoisOutput) {
        this(
                cidr,
                allCidrs,
                ipRange,
                null,
                null,
                "",
                "",
                matchedIpAddresses,
                country,
                registrant,
                netName,
                descriptions,
                adminContacts,
                techContacts,
                abuseContacts,
                rawWhoisOutput);
    }

    public WhoisCidrInfo(
            Cidr cidr,
            List<Cidr> allCidrs,
            String ipRange,
            Cidr inetnumCidr,
            Cidr routeCidr,
            String inetnumIpRange,
            String routeIpRange,
            List<String> matchedIpAddresses,
            String country,
            String registrant,
            String netName,
            List<String> descriptions,
            List<String> adminContacts,
            List<String> techContacts,
            List<String> abuseContacts,
            String rawWhoisOutput) {
        this(
                true,
                Objects.requireNonNull(cidr, "cidr must not be null"),
                allCidrs,
                ipRange,
                inetnumCidr,
                routeCidr,
                inetnumIpRange,
                routeIpRange,
                matchedIpAddresses,
                country,
                registrant,
                netName,
                descriptions,
                adminContacts,
                techContacts,
                abuseContacts,
                rawWhoisOutput);
    }

    private WhoisCidrInfo(
            boolean success,
            Cidr cidr,
            List<Cidr> allCidrs,
            String ipRange,
            Cidr inetnumCidr,
            Cidr routeCidr,
            String inetnumIpRange,
            String routeIpRange,
            List<String> matchedIpAddresses,
            String country,
            String registrant,
            String netName,
            List<String> descriptions,
            List<String> adminContacts,
            List<String> techContacts,
            List<String> abuseContacts,
            String rawWhoisOutput) {
        this.success = success;
        this.cidr = cidr;
        this.allCidrs = allCidrs == null || allCidrs.isEmpty()
                ? (cidr != null ? List.of(cidr) : List.of())
                : Collections.unmodifiableList(new ArrayList<>(new LinkedHashSet<>(allCidrs)));
        this.ipRange = ipRange != null ? ipRange : "";
        this.inetnumCidr = inetnumCidr;
        this.routeCidr = routeCidr;
        this.inetnumIpRange = inetnumIpRange != null ? inetnumIpRange : "";
        this.routeIpRange = routeIpRange != null ? routeIpRange : "";
        this.matchedIpAddresses = new LinkedHashSet<>();
        if (matchedIpAddresses != null) {
            this.matchedIpAddresses.addAll(matchedIpAddresses);
        }
        this.ipDomains = new LinkedHashMap<>();
        this.country = country != null ? country : "";
        this.registrant = registrant != null ? registrant : "";
        this.netName = netName != null ? netName : "";
        this.descriptions = descriptions == null
                ? List.of()
                : Collections.unmodifiableList(new ArrayList<>(new LinkedHashSet<>(descriptions)));
        this.adminContacts = adminContacts == null
                ? List.of()
                : Collections.unmodifiableList(new ArrayList<>(new LinkedHashSet<>(adminContacts)));
        this.techContacts = techContacts == null
                ? List.of()
                : Collections.unmodifiableList(new ArrayList<>(new LinkedHashSet<>(techContacts)));
        this.abuseContacts = abuseContacts == null
                ? List.of()
                : Collections.unmodifiableList(new ArrayList<>(new LinkedHashSet<>(abuseContacts)));
        this.rawWhoisOutput = rawWhoisOutput != null ? rawWhoisOutput : "";
    }

    /**
     * レートリミットや実行エラー等によりwhois解決に失敗・未検索となったIPアドレス用の失敗エントリを生成します。
     *
     * @param ipAddress 未解決のIPアドレス
     * @return 失敗フラグ（{@code success == false}）を持つ {@link WhoisCidrInfo}
     */
    public static WhoisCidrInfo failed(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            throw new IllegalArgumentException("ipAddress must not be null or blank");
        }
        return new WhoisCidrInfo(
                false,
                null,
                List.of(),
                "",
                null,
                null,
                "",
                "",
                List.of(ipAddress.trim()),
                "",
                "",
                "",
                List.of(),
                List.of(),
                List.of(),
                List.of(),
                "");
    }

    /**
     * whois解決に成功したかどうかを返します（{@code true}: 成功、{@code false}: 失敗・未検索）。
     */
    public boolean isSuccess() {
        return success;
    }

    /**
     * このCIDR領域に該当する入力IPアドレスを追加します。
     *
     * @param ipAddress 追加するIPアドレス
     */
    public void addMatchedIpAddress(String ipAddress) {
        addMatchedIpAddress(ipAddress, null);
    }

    /**
     * このCIDR領域に該当する入力IPアドレスと、その名前解決元のドメイン（任意）を追加します。
     *
     * @param ipAddress 追加するIPアドレス
     * @param domain    名前解決元のドメイン名（直接IP指定の場合は {@code null} または空文字列）
     */
    public void addMatchedIpAddress(String ipAddress, String domain) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return;
        }
        String trimmedIp = ipAddress.trim();
        this.matchedIpAddresses.add(trimmedIp);
        if (domain != null && !domain.isBlank()) {
            this.ipDomains.computeIfAbsent(trimmedIp, k -> new LinkedHashSet<>()).add(domain.trim());
        }
    }

    /**
     * 代表となるCIDR情報（IPアドレスとプレフィックス長）を返します。
     */
    public Cidr getCidr() {
        return cidr;
    }

    /**
     * 検出されたすべてのCIDR一覧（inetnum範囲が複数CIDRに分割された場合などを含む）を返します。
     */
    public List<Cidr> getAllCidrs() {
        return allCidrs;
    }

    /**
     * IPアドレス範囲表記（例: "192.0.2.0 - 192.0.2.255"）を返します。
     */
    public String getIpRange() {
        return ipRange;
    }

    /**
     * 参考資料としての inetnum（割り当て範囲）由来のCIDRを返します（存在しない場合は {@code null}）。
     */
    public Cidr getInetnumCidr() {
        return inetnumCidr;
    }

    /**
     * 参考資料としての route（BGP経路情報）由来のCIDRを返します（存在しない場合は {@code null}）。
     */
    public Cidr getRouteCidr() {
        return routeCidr;
    }

    /**
     * 参考資料としての inetnum（割り当て範囲）由来のIPアドレス範囲表記を返します（存在しない場合は空文字列）。
     */
    public String getInetnumIpRange() {
        return inetnumIpRange;
    }

    /**
     * 参考資料としての route（BGP経路情報）由来のIPアドレス範囲表記を返します（存在しない場合は空文字列）。
     */
    public String getRouteIpRange() {
        return routeIpRange;
    }

    /**
     * このCIDRに分類された入力IPアドレスの一覧（追加順・重複なし）を返します。
     */
    public List<String> getMatchedIpAddresses() {
        return List.copyOf(matchedIpAddresses);
    }

    /**
     * このCIDRに分類されたすべてのドメイン名の一覧（追加順・重複なし）を返します。
     */
    public List<String> getMatchedDomains() {
        Set<String> allDomains = new LinkedHashSet<>();
        for (Set<String> domains : ipDomains.values()) {
            allDomains.addAll(domains);
        }
        return List.copyOf(allDomains);
    }

    /**
     * 指定されたIPアドレスに紐づくドメイン名の一覧（追加順・重複なし）を返します。
     *
     * @param ipAddress 対象のIPアドレス
     * @return 対応するドメイン名一覧（存在しない場合は空リスト）
     */
    public List<String> getMatchedDomains(String ipAddress) {
        if (ipAddress == null || ipAddress.isBlank()) {
            return List.of();
        }
        Set<String> domains = ipDomains.get(ipAddress.trim());
        if (domains == null || domains.isEmpty()) {
            return List.of();
        }
        return List.copyOf(domains);
    }

    /**
     * 国コード（例: "JP", "US"）を返します。
     */
    public String getCountry() {
        return country;
    }

    /**
     * 登録組織名・登録者名（org-name / Organization / descr 等）を返します。
     */
    public String getRegistrant() {
        return registrant;
    }

    /**
     * ネットワーク名（netname / NetName）を返します。
     */
    public String getNetName() {
        return netName;
    }

    /**
     * 説明・備考情報（descr / Comment 等）の一覧を返します。
     */
    public List<String> getDescriptions() {
        return descriptions;
    }

    /**
     * 管理者連絡先（admin-c / OrgAdminHandle 等）の一覧を返します。
     */
    public List<String> getAdminContacts() {
        return adminContacts;
    }

    /**
     * 技術連絡先（tech-c / OrgTechHandle 等）の一覧を返します。
     */
    public List<String> getTechContacts() {
        return techContacts;
    }

    /**
     * アビューズ連絡先（abuse-mailbox / OrgAbuseEmail / abuse-c 等）の一覧を返します。
     */
    public List<String> getAbuseContacts() {
        return abuseContacts;
    }

    /**
     * 生のwhois出力テキスト全文を返します。
     */
    public String getRawWhoisOutput() {
        return rawWhoisOutput;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof WhoisCidrInfo that)) return false;
        return success == that.success
                && Objects.equals(cidr, that.cidr)
                && Objects.equals(allCidrs, that.allCidrs)
                && Objects.equals(ipRange, that.ipRange)
                && Objects.equals(inetnumCidr, that.inetnumCidr)
                && Objects.equals(routeCidr, that.routeCidr)
                && Objects.equals(inetnumIpRange, that.inetnumIpRange)
                && Objects.equals(routeIpRange, that.routeIpRange)
                && Objects.equals(matchedIpAddresses, that.matchedIpAddresses)
                && Objects.equals(ipDomains, that.ipDomains)
                && Objects.equals(country, that.country)
                && Objects.equals(registrant, that.registrant)
                && Objects.equals(netName, that.netName)
                && Objects.equals(descriptions, that.descriptions)
                && Objects.equals(adminContacts, that.adminContacts)
                && Objects.equals(techContacts, that.techContacts)
                && Objects.equals(abuseContacts, that.abuseContacts)
                && Objects.equals(rawWhoisOutput, that.rawWhoisOutput);
    }

    @Override
    public int hashCode() {
        return Objects.hash(
                success,
                cidr,
                allCidrs,
                ipRange,
                inetnumCidr,
                routeCidr,
                inetnumIpRange,
                routeIpRange,
                matchedIpAddresses,
                ipDomains,
                country,
                registrant,
                netName,
                descriptions,
                adminContacts,
                techContacts,
                abuseContacts,
                rawWhoisOutput);
    }

    @Override
    public String toString() {
        return "WhoisCidrInfo{" +
                "success=" + success +
                ", cidr=" + cidr +
                ", allCidrs=" + allCidrs +
                ", ipRange='" + ipRange + '\'' +
                ", inetnumCidr=" + inetnumCidr +
                ", routeCidr=" + routeCidr +
                ", inetnumIpRange='" + inetnumIpRange + '\'' +
                ", routeIpRange='" + routeIpRange + '\'' +
                ", matchedIpAddresses=" + matchedIpAddresses +
                ", ipDomains=" + ipDomains +
                ", country='" + country + '\'' +
                ", registrant='" + registrant + '\'' +
                ", netName='" + netName + '\'' +
                ", descriptions=" + descriptions +
                ", adminContacts=" + adminContacts +
                ", techContacts=" + techContacts +
                ", abuseContacts=" + abuseContacts +
                '}';
    }
}

