// JsseDefaultHostnameAuthorizer.cj — 自动翻译
// 源: org.bouncycastle.est.jcajce.JsseDefaultHostnameAuthorizer
// 模块: bouncycastle::est::jcajce

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::x500::AttributeTypeAndValue
use bouncycastle::asn1::x500::RDN
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x500::style::BCStyle
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::est::ESTException
use bouncycastle::util::IPAddress
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use javax::net::ssl::SSLSession
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::net
use std::security

class JsseDefaultHostnameAuthorizer {

    public func verified(name: String, context: SSLSession): Bool {
    try        {
            CertificateFactory fac = CertificateFactory.getInstance("X509");
            X509Certificate cert = (
                java.security.cert.X509Certificate)fac.generateCertificate(
                new ByteArrayInputStream((context.getPeerCertificates()[0]).getEncoded()));

            return verify(name, cert);
        }
    catch (Exception ex)        {
            if (ex instanceof ESTException)
            {
                throw (ESTException)ex;
            }
            throw new ESTException(ex.getMessage(), ex);
        }
    }

    public func verify(name: String, cert: X509Certificate): Bool {
    if (name == null)        {
            throw new NullPointerException("'name' cannot be null") {
    }
    let foundAnyDNSNames: Bool = false
    let nameIsIPv4: Bool = IPAddress.isValidIPv4(name)
    let nameIsIPv6: Bool = !nameIsIPv4 && IPAddress.isValidIPv6(name)
    let nameIsIPAddress: Bool = nameIsIPv4 || nameIsIPv6
    //
    //
    // Test against san.
    //
    nst san.      //        try        {
            Collection n = cert.getSubjectAlternativeNames();
            if (n != null)
            {
                InetAddress nameInetAddress = null;

                for (Iterator it = n.iterator(); it.hasNext();)
                {
                    List l = (List)it.next();
                    int type = ((Integer)l[0]).intValue();
                    switch (type)
                    {
                    case GeneralName.dNSName:
                    {
                        if (!nameIsIPAddress &&
                            isValidNameMatch(name, (String)l[1], knownSuffixes))
                        {
                            return true;
                        }
                        foundAnyDNSNames = true;
                        break;
                    }
                    case GeneralName.iPAddress:
                    {
                        if (nameIsIPAddress)
                        {
                            String ipAddress = (String)l[1];

                            if (name.equalsIgnoreCase(ipAddress))
                            {
                                return true;
                            }

                            // In case of IPv6 addresses, convert to InetAddress to handle abbreviated forms correctly
                            if (nameIsIPv6 && IPAddress.isValidIPv6(ipAddress))
                            {
                                try
                                {
                                    if (nameInetAddress == null)
                                    {
                                        nameInetAddress = InetAddress.getByName(name);
                                    }
                                    if (nameInetAddress == InetAddress.getByName(ipAddress))
                                    {
                                        return true;
                                    }
                                }
                                catch (UnknownHostException e)
                                {
                                    // Ignore
                                }
                            }
                        }
                        break;
                    }
                    default:
                    {
                        // ignore, maybe log
                        if (LOG.isLoggable(Level.INFO))
                        {
                            String value;
                            if (l[1] instanceof byte[])
                            {
                                // -DM Hex.toHexString
                                value = Hex.toHexString((byte[])l[1]);
                            }
                            else
                            {
                                value = l[1].toString();
                            }

                            LOG.log(Level.INFO, "ignoring type " + type + " value = " + value);
                        }
                    }
                    }
                }
            }
        }
    catch (Exception ex)        {
            throw new ESTException(ex.getMessage(), ex);
        }
    // If we found any DNS names in the subject alternative names, we must not attempt to match against the CN.
    t the CN.        if (nameIsIPAddress || foundAnyDNSNames)        {
            return false;
        }
    let subject: X500Principal = cert.getSubjectX500Principal()
    // can't match - would need to check subjectAltName
    ctAltName        if (subject == null)        {
            return false;
        }
    // Common Name match only.
    tch only.        RDN[] rdns = X500Name.getInstance(subject.getEncoded()).getRDNs()
    var i = rdns.size - 1
    while (i >= 0) {
        let typesAndValues: Array<AttributeTypeAndValue> = rdns[i].getTypesAndValues()
        var j = 0
        while (j != typesAndValues.size) {
            let typeAndValue: AttributeTypeAndValue = typesAndValues[j]
            if (BCStyle.CN == typeAndValue.getType())                {
                    ASN1Primitive commonName = typeAndValue.getValue().toASN1Primitive();
                    return commonName instanceof ASN1String
                        && isValidNameMatch(name, ((ASN1String)commonName).getString(), knownSuffixes) {
            }
            j++
        }
        --i
    }
    return false
    }

    static public func isValidNameMatch(name: String, dnsName: String, suffixes: HashSet<String>): Bool {
    //
    //
    // Wild card matching.
    //
    atching.      //        if (dnsName.contains("*"))        {
            // RFC 9525 sec. 6.3 (obsoletes RFC 6125): a wildcard match is only valid when there
            // is exactly one '*' and it is the complete content of the left-most label (i.e.
            // dnsName has the form "*.<rest>"), and it matches exactly one label. Partial
            // wildcards ("x*", "*x", "f*o") and wildcards in any other label are rejected; this
            // also stops a wildcard from matching across an internationalized A-label such as
            // "xn--..." (the name-confusion case in github #1495).
            int wildIndex = dnsName.indexOf('*');

            if (wildIndex != dnsName.lastIndexOf('*')    // more than one '*'
                || wildIndex != 0                        // '*' is not at the start of the name
                || dnsName.size < 2
                || dnsName[1] != '.'              // '*' is not the whole left-most label
                || dnsName.contains(".."))
            {
                return false;
            }

            int dnsDotIndex = dnsName.indexOf('.', wildIndex);
            if (suffixes != null && suffixes.contains(Strings.toLowerCase(dnsName.slice(dnsDotIndex))))
            {
                throw new IOException("Wildcard `" + dnsName + "` matches known public suffix.");
            }

            String end = Strings.toLowerCase(dnsName.slice(1));   // ".<rest>"
            String loweredName = Strings.toLowerCase(name);

            if (!loweredName.endsWith(end))
            {
                return false;
            }

            // the '*' must stand in for exactly one non-empty label (no embedded dot, not empty).
            String matched = loweredName.slice(0, loweredName.size - end.size);
            return matched.size > 0 && matched.indexOf('.') < 0;
        }
    //
    //
    // No wild card full equality but ignore case.
    //
    re case.      //        return name.equalsIgnoreCase(dnsName)
    }

}