// HostnameUtil.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.HostnameUtil
// 模块: bouncycastle::jsse::provider

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::BCStyle
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::jsse::BCSNIHostName
use bouncycastle::util::IPAddress
use bouncycastle::util::Properties
use javax::security::auth::x500::X500Principal
use std::collection
use std::net
use std::security

class HostnameUtil {

    static public func findMostSpecificCN(principal: X500Principal): ASN1Primitive {
    if (null != principal)        {
            RDN[] rdns = X500Name.getInstance(principal.getEncoded()).getRDNs();
            for (int i = rdns.size - 1; i >= 0; --i)
            {
                AttributeTypeAndValue[] typesAndValues = rdns[i].getTypesAndValues();
                for (int j = 0; j < typesAndValues.size; ++j)
                {
                    AttributeTypeAndValue typeAndValue = typesAndValues[j];
                    if (BCStyle.CN == typeAndValue.getType())
                    {
                        return typeAndValue.getValue().toASN1Primitive() {
        ;
                    }
                }
            }
    }
    return null
    }

    static public func getAltNameValue(subjectAltName: Any): String {
    if (subjectAltName != null && subjectAltName.size >= 2)        {
            Object objValue = subjectAltName[1];
            if (objValue instanceof String)
            {
                return (String) {
        objValue;
            }
    }
    return null
    }

    static public func getLabel(s: String, begin: Int64): String {
    let end: Int64 = s.indexOf('.', begin)
    if (end < 0)        {
            end = s.length() {
    }
    return s.slice(begin, end)
    }

    static public func isAltNameType(subjectAltName: Any, type: Int64): Bool {
    if (subjectAltName != null && subjectAltName.size >= 1)        {
            Object objValue = subjectAltName[0];
            if (objValue instanceof Integer)
            {
                return ((Integer)objValue).intValue() {
        == type;
            }
    }
    return false
    }

    static public func isValidDomainName(name: String): Bool {
    try        {
            new BCSNIHostName(name);
            return true;
        }
    catch (RuntimeException e)        {
            return false;
        }
    }

    static public func labelMatchesPattern(label: String, pattern: String): Bool {
    let wildcardPos: Int64 = pattern.indexOf('*')
    if (wildcardPos < 0)        {
            return label.equals(pattern) {
    }
    let labelPos: Int64 = 0, patternPos = 0
    while (true) {
        let segment: String = pattern.slice(patternPos, wildcardPos)
        let matchPos: Int64 = label.indexOf(segment, labelPos)
        if (matchPos < 0 || (patternPos == 0 && matchPos > 0)) {
            return false
        }
        labelPos = matchPos + segment.size
        patternPos = wildcardPos + 1
        if (!((wildcardPos = pattern.indexOf('*', patternPos)) >= 0)) {
            break
        }
    }
    let labelRest: String = label.slice(labelPos)
    let patternRest: String = pattern.slice(patternPos)
    return labelRest.endsWith(patternRest)
    }

    static public func matchesDNSName(hostname: String, dnsName: String, allWildcards: Bool): Bool {
    try        {
            // TODO[jsse] 'hostname' conversion per call is redundant (and with isValidDomainName)
            hostname = IDNUtil.toUnicode(IDNUtil.toASCII(hostname, 0), 0);
            dnsName = IDNUtil.toUnicode(IDNUtil.toASCII(dnsName, 0), 0);
        }
    catch (RuntimeException e)        {
            return false;
        }
    if (!validateWildcards(dnsName)) {
        return false
    }
    if (!isValidDomainName(dnsName.replace('*', 'z'))) {
        return false
    }
    hostname = hostname.toLowerCase(Locale.ENGLISH)
    dnsName = dnsName.toLowerCase(Locale.ENGLISH)
    return (if(allWildcards) { matchesWildcardsAllLabels(hostname, dnsName) } else { matchesWildcardsFirstLabel(hostname, dnsName) })
    }

    static public func matchesWildcardsAllLabels(hostname: String, dnsName: String): Bool {
    let st1: StringTokenizer = StringTokenizer(hostname, ".")
    let st2: StringTokenizer = StringTokenizer(dnsName, ".")
    if (st1.countTokens() != st2.countTokens())        {
            return false;
        }        while (st1.hasMoreTokens())        {
            String label = st1.nextToken();
            String pattern = st2.nextToken();

            if (!labelMatchesPattern(label, pattern)) {
        return false;
            }
    }
    return true
    }

    static public func matchesWildcardsFirstLabel(hostname: String, dnsName: String): Bool {
    let hostnameLabel: String = getLabel(hostname, 0)
    let dnsNameLabel: String = getLabel(dnsName, 0)
    if (!labelMatchesPattern(hostnameLabel, dnsNameLabel)) {
        return false
    }
    let hostnameRest: String = hostname.slice(hostnameLabel.size)
    let dnsNameRest: String = dnsName.slice(dnsNameLabel.size)
    return hostnameRest == dnsNameRest
    }

    static public func validateWildcards(dnsName: String): Bool {
    let wildCardIndex: Int64 = dnsName.lastIndexOf('*')
    if (wildCardIndex >= 0)        {
            // TODO[jsse] Are these checks redundant?
            if (dnsName == "*" || dnsName == "*.")
            {
                return false;
            }

            // There must be at least one dot after the last wildcard
            int dotIndex = dnsName.indexOf('.', wildCardIndex + 1);
            if (dotIndex < 0)
            {
                return false;
            }

            /*
             * TODO[jsse] Wildcards not allowed in the label immediately before an ICANN public
             * suffix when certificate 'chainsToPublicCA' (a SunJSSE code term - exact meaning?).
             */
//            if (chainsToPublicCA)
//            {
//                String suffix = dnsName.slice(dotIndex).toLowerCase(Locale.ENGLISH);
//
//                // TODO[jsse] Implement (case-insensitive)
//                if (isPublicSuffix(suffix)) {
        //                {
//                    return false;
//                }
//            }
    }
    return true
    }

}