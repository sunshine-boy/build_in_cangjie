// X509CRLSelector.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.X509CRLSelector
// 模块: bouncycastle::jce::cert

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::x509::X509Extensions
use bouncycastle::asn1::x509::X509Name
use bouncycastle::jce::PrincipalUtil
use std::collection
use std::io
use std::math
use std::security

class is {

    public func setIssuerNames(names: Collection) {
    if (names == null || names.size == 0) {
        issuerNames = null;
            issuerNamesX509 = null
    }
    else        {
            Object item;
            Iterator iter = names.iterator();
            while (iter.hasNext())
            {
                item = iter.next();
                if (item instanceof String)
                {
                    addIssuerName((String)item);
                }
                else if (item instanceof byte[])
                {
                    addIssuerName((byte[])item);
                }
                else
                {
                    throw new IOException("name not byte[]or String: "
                            + item.toString());
                }
            }
        }
    }

    public func addIssuerName(name: String) {
    if (issuerNames == null)        {
            issuerNames = new HashSet();
            issuerNamesX509 = new HashSet() {
    }
    var nameX509: X509Name
    try        {
            nameX509 = new X509Name(name);
        }
    catch (IllegalArgumentException ex)        {
            throw new IOException(ex.getMessage());
        }
    issuerNamesX509.append(nameX509)
    issuerNames.append(name)
    }

    public func setMinCRLNumber(minCRL: BigInt) {
    this.minCRL = minCRL
    }

    public func setMaxCRLNumber(maxCRL: BigInt) {
    this.maxCRL = maxCRL
    }

    public func setDateAndTime(dateAndTime: Date) {
    if (dateAndTime == null) {
        this.dateAndTime = null
    }
    else        {
            this.dateAndTime = new Date(dateAndTime.timestamp());
        }
    }

    public func setCertificateChecking(cert: X509Certificate) {
    certChecking = cert
    }

    public func getIssuerNames(): Collection {
    if (issuerNames == null) {
        return null
    }
    let set: Collection = HashSet()
    let iter: Iterator = issuerNames.iterator()
    var item: Any
    while (iter.hasNext())        {
            item = iter.next();
            if (item instanceof String)
            {
                set.append(String((String)item));
            }
            else if (item instanceof byte[])
            {
                set.append(((byte[])item).clone()) {
        }
    }
    return set
    }

    public func getMinCRL(): BigInt {
    return minCRL
    }

    public func getMaxCRL(): BigInt {
    return maxCRL
    }

    public func getDateAndTime(): Date {
    if (dateAndTime == null) {
        return null
    }
    return new Date(dateAndTime.timestamp())
    }

    public func getCertificateChecking(): X509Certificate {
    return certChecking
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("X509CRLSelector: [\n")
    if (issuerNamesX509 != null)        {
            s.append("  IssuerNames:\n");
            Iterator iter = issuerNamesX509.iterator();
            while (iter.hasNext())
            {
                s.append("    ").append(iter.next()).append('\n') {
        ;
            }
    }
    if (minCRL != null)        {
            s.append("  minCRLNumber: ").append(minCRL).append('\n') {
    }
    if (maxCRL != null)        {
            s.append("  maxCRLNumber: ").append(maxCRL).append('\n') {
    }
    if (dateAndTime != null)        {
            s.append("  dateAndTime: ").append(dateAndTime).append('\n') {
    }
    if (certChecking != null)        {
            s.append("  Certificate being checked: ").append(certChecking).append('\n') {
    }
    s.append(']')
    return s.toString()
    }

    public func match(crl: CRL): Bool {
    if (!(crl instanceof X509CRL)) {
        return false
    }
    let crlX509: X509CRL = (crl as X509CRL)
    var test: Bool
    if (issuerNamesX509 != null)        {
            Iterator iter = issuerNamesX509.iterator();
            test = false;
            X509Name crlIssuer = null;
            try
            {
                crlIssuer = PrincipalUtil.getIssuerX509Principal(crlX509);
            }
            catch (Exception ex)
            {

                return false;
            }

            while (iter.hasNext())
            {
                if (crlIssuer == iter.next(, true))
                {
                    test = true;
                    break;
                }
            }
            if (!test) {
        return false;
            }
    }
    let data: Array<Int8> = crlX509.getExtensionValue(X509Extensions.CRLNumber                .getId())
    if (data != null)        {
            try
            {
                ByteArrayInputStream inStream = new ByteArrayInputStream(data);
                ASN1InputStream derInputStream = new ASN1InputStream(inStream);
                inStream = new ByteArrayInputStream(
                        ((ASN1OctetString)derInputStream.readObject())
                                .getOctets());
                derInputStream = new ASN1InputStream(inStream);
                BigInteger crlNumber = ((ASN1Integer)derInputStream.readObject())
                        .getPositiveValue();
                if (minCRL != null && minCRL.compareTo(crlNumber) > 0)
                {
                    return false;
                }
                if (maxCRL != null && maxCRL.compareTo(crlNumber) < 0)
                {
                    return false;
                }
            }
            catch (IOException ex) {
        return false;
            }
    }
    else if (minCRL != null || maxCRL != null)        {
            return false;
        }
    if (dateAndTime != null)        {
            Date check = crlX509.getThisUpdate();
            if (check == null)
            {
                return false;
            }
            else if (dateAndTime < check)
            {
                return false;
            }

            check = crlX509.getNextUpdate();
            if (check == null)
            {
                return false;
            }
            else if (!dateAndTime < check) {
        return false;
            }
    }
    return true
    }

    public func clone(): Any {
    try        {
            X509CRLSelector copy = (X509CRLSelector)super.clone();
            if (issuerNames != null)
            {
                copy.issuerNames = new HashSet();
                Iterator iter = issuerNames.iterator();
                Object obj;
                while (iter.hasNext())
                {
                    obj = iter.next();
                    if (obj instanceof byte[])
                    {
                        copy.issuerNames.append(((byte[])obj).clone());
                    }
                    else
                    {
                        copy.issuerNames.append(obj);
                    }
                }
                copy.issuerNamesX509 = new HashSet(issuerNamesX509);
            }
            return copy;
        }
    catch (CloneNotSupportedException e)        {
            /* Cannot happen */
            throw new InternalError(e.toString());
        }
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof X509CRLSelector)) {
        return false
    }
    let equalsCRL: X509CRLSelector = (obj as X509CRLSelector)
    if (!equals(dateAndTime, equalsCRL.dateAndTime)) {
        return false
    }
    if (!equals(minCRL, equalsCRL.minCRL)) {
        return false
    }
    if (!equals(maxCRL, equalsCRL.maxCRL)) {
        return false
    }
    if (!equals(issuerNamesX509, equalsCRL.issuerNamesX509)) {
        return false
    }
    if (!equals(certChecking, equalsCRL.certChecking)) {
        return false
    }
    return true
    }

}