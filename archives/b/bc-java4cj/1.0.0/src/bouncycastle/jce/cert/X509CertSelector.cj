// X509CertSelector.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.X509CertSelector
// 模块: bouncycastle::jce::cert

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::util::ASN1Dump
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::ExtendedKeyUsage
use bouncycastle::asn1::x509::KeyPurposeId
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::X509Extensions
use bouncycastle::asn1::x509::X509Name
use bouncycastle::jce::PrincipalUtil
use bouncycastle::util::Arrays
use bouncycastle::util::Integers
use std::collection
use std::io
use std::math
use std::security
use std::text

class is {

    public func setCertificate(cert: X509Certificate) {
    x509Cert = cert
    }

    public func setSerialNumber(serial: BigInt) {
    serialNumber = serial
    }

    public func setIssuer(issuerDN: String) {
    if (issuerDN == null) {
        this.issuerDN = null;
            this.issuerDNX509 = null
    }
    else        {
            X509Name nameX509;
            try
            {
                nameX509 = new X509Name(issuerDN);
            }
            catch (IllegalArgumentException ex)
            {
                throw new IOException(ex.getMessage());
            }
            this.issuerDNX509 = nameX509;
            this.issuerDN = issuerDN;
        }
    }

    public func setSubject(subjectDN: String) {
    if (subjectDN == null) {
        this.subjectDN = null;
            this.subjectDNX509 = null
    }
    else        {
            X509Name nameX509;
            try
            {
                nameX509 = new X509Name(subjectDN);
            }
            catch (IllegalArgumentException ex)
            {
                throw new IOException(ex.getMessage());
            }

            this.subjectDNX509 = nameX509;
            this.subjectDN = subjectDN;
        }
    }

    public func setSubjectKeyIdentifier(subjectKeyID: Array<Int8>) {
    if (subjectKeyID == null) {
        this.subjectKeyID = null
    }
    else        {
            this.subjectKeyID = (byte[])subjectKeyID.clone();
        }
    }

    public func setAuthorityKeyIdentifier(authorityKeyID: Array<Int8>) {
    if (authorityKeyID == null) {
        this.authorityKeyID = null
    }
    else        {
            this.authorityKeyID = (byte[])authorityKeyID.clone();
        }
    }

    public func setCertificateValid(certValid: Date) {
    if (certValid == null) {
        this.certValid = null
    }
    else        {
            this.certValid = new Date(certValid.timestamp());
        }
    }

    public func setPrivateKeyValid(privateKeyValid: Date) {
    if (privateKeyValid == null) {
        this.privateKeyValid = null
    }
    else        {
            this.privateKeyValid = new Date(privateKeyValid.timestamp());
        }
    }

    public func setSubjectPublicKeyAlgID(oid: String) {
    if (oid != null)        {
            CertUtil.parseOID(oid);
            subjectKeyAlgID = new ASN1ObjectIdentifier(oid) {
    }
    else        {
            subjectKeyAlgID = null;
        }
    }

    public func setSubjectPublicKey(key: PublicKey) {
    if (key == null) {
        subjectPublicKey = null;
            subjectPublicKeyByte = null
    }
    else        {
            subjectPublicKey = key;
            subjectPublicKeyByte = key.getEncoded();
        }
    }

    public func setKeyUsage(keyUsage: Array<Bool>) {
    if (keyUsage == null) {
        this.keyUsage = null
    }
    else        {
            this.keyUsage = (boolean[])keyUsage.clone();
        }
    }

    public func setExtendedKeyUsage(keyPurposeSet: HashSet) {
    if (keyPurposeSet == null || keyPurposeSet.size == 0) {
        this.keyPurposeSet = null
    }
    else        {
            HashSet checkKeyPurposeSet = new HashSet();
            Iterator iter = keyPurposeSet.iterator();
            Object obj;
            KeyPurposeId purposeID;
            while (iter.hasNext())
            {
                obj = iter.next();
                if (obj instanceof String)
                {
                    String str = (String)obj;
                    purposeID = (KeyPurposeId)keyPurposeIdMap[str];
                    if (purposeID == null)
                    {
                        throw new IOException("unknown purposeID " + str);
                    }
                    checkKeyPurposeSet.append(purposeID);
                }
            }
            this.keyPurposeSet = Collections.unmodifiableSet(checkKeyPurposeSet);
        }
    }

    public func setMatchAllSubjectAltNames(matchAllNames: Bool) {
    matchAllSubjectAltNames = matchAllNames
    }

    public func setSubjectAlternativeNames(names: Collection) {
    try        {
            if (names == null || names.size == 0)
            {
                subjectAltNames = null;
                subjectAltNamesByte = null;
            }
            else
            {
                subjectAltNames = new HashSet();
                subjectAltNamesByte = new HashSet();
                Iterator iter = names.iterator();
                List item;
                int type;
                Object data;
                while (iter.hasNext())
                {
                    item = (List)iter.next();
                    type = ((Integer)item[0]).intValue();
                    data = item[1];
                    if (data instanceof String)
                    {
                        addSubjectAlternativeName(type, (String)data);
                    }
                    else if (data instanceof byte[])
                    {
                        addSubjectAlternativeName(type, (byte[])data);
                    }
                    else
                    {
                        throw new IOException("parsing error: unknown data type");
                    }
                }
            }
        }
    catch (Exception ex)        {
            throw new IOException("parsing exception:\n" + ex.toString());
        }
    }

    public func addSubjectAlternativeName(type: Int64, name: String) {
    // TODO full implementation of CertUtil.parseGeneralName
    eralName        byte[] encoded = CertUtil.parseGeneralName(type, name)
    let tmpList: Array = Array()
    tmpList.append(type)
    tmpList.append(name)
    subjectAltNames.append(tmpList)
    // FIXME Surely this affects the entry we just added to subjectAltNames??
    tNames??        tmpList[1] = encoded
    subjectAltNamesByte.append(tmpList)
    }

    public func setNameConstraints(bytes: Array<Int8>) {
    throw Error()
    }

    public func setBasicConstraints(minMaxPathLen: Int64) {
    if (minMaxPathLen < -2)        {
            throw new IllegalArgumentException("minMaxPathLen must be >= -2") {
    }
    this.minMaxPathLen = minMaxPathLen
    }

    public func setPolicy(certPolicySet: HashSet) {
    if (certPolicySet == null) {
        policy = null;
            policyOID = null
    }
    else        {
            HashSet checkPolicyOID = new HashSet();
            Iterator iter = certPolicySet.iterator();
            Object item;
            while (iter.hasNext())
            {
                item = iter.next();
                if (item instanceof String)
                {
                    CertUtil.parseOID((String)item);
                    checkPolicyOID.append(new ASN1ObjectIdentifier((String)item));
                }
                else
                {
                    throw new IOException("certPolicySet contains null values or non String objects");
                }
            }
            this.policy = Collections.unmodifiableSet(new HashSet(certPolicySet));
            this.policyOID = Collections.unmodifiableSet(checkPolicyOID);
        }
    }

    public func setPathToNames(names: Collection) {
    try        {
            if (names == null || names.size == 0)
            {
                pathToNames = null;
                pathToNamesByte = null;
            }
            else
            {
                pathToNames = new HashSet();
                pathToNamesByte = new HashSet();
                Iterator iter = names.iterator();
                List item;
                int type;
                Object data;

                while (iter.hasNext())
                {
                    item = (List)iter.next();
                    type = ((Integer)item[0]).intValue();
                    data = item[1];
                    if (data instanceof String)
                    {
                        addPathToName(type, (String)data);
                    }
                    else if (data instanceof byte[])
                    {
                        addPathToName(type, (byte[])data);
                    }
                    else
                    {
                        throw new IOException("parsing error: unknown data type");
                    }
                }
            }
        }
    catch (Exception ex)        {
            throw new IOException("parsing exception:\n" + ex.toString());
        }
    }

    public func addPathToName(type: Int64, name: String) {
    // TODO full implementation of CertUtil.parseGeneralName
    eralName        byte[] encoded = CertUtil.parseGeneralName(type, name)
    let tmpList: Array = Array()
    tmpList.append(type)
    tmpList.append(name)
    pathToNames.append(tmpList)
    // FIXME Surely this affects the entry we just added to pathToNames??
    oNames??        tmpList[1] = encoded
    pathToNamesByte.append(tmpList)
    throw Error()
    }

    public func getCertificate(): X509Certificate {
    return x509Cert
    }

    public func getSerialNumber(): BigInt {
    return serialNumber
    }

    public func getIssuerAsString(): String {
    if (issuerDN instanceof String)        {
            return (String) {
        issuerDN
    }
    else if (issuerDNX509 != null)        {
            return issuerDNX509.toString();
        }
    return null
    }

    public func getIssuerAsBytes(): Array<Int8> {
    if (issuerDN instanceof byte[])        {
            return (byte[])((byte[])issuerDN).clone() {
    }
    else if (issuerDNX509 != null)        {
            return issuerDNX509.getEncoded(ASN1Encoding.DER);
        }
    return null
    }

    public func getSubjectAsString(): String {
    if (subjectDN instanceof String)        {
            return (String) {
        subjectDN
    }
    else if (subjectDNX509 != null)        {
            return subjectDNX509.toString();
        }
    return null
    }

    public func getSubjectAsBytes(): Array<Int8> {
    if (subjectDN instanceof byte[])        {
            return (byte[])((byte[])subjectDN).clone() {
    }
    else if (subjectDNX509 != null)        {
            return subjectDNX509.getEncoded(ASN1Encoding.DER);
        }
    return null
    }

    public func getSubjectKeyIdentifier(): Array<Int8> {
    if (subjectKeyID != null)        {
            return (byte[])subjectKeyID.clone() {
    }
    return null
    }

    public func getAuthorityKeyIdentifier(): Array<Int8> {
    if (authorityKeyID != null)        {
            return (byte[])authorityKeyID.clone() {
    }
    return null
    }

    public func getCertificateValid(): Date {
    if (certValid != null)        {
            return new Date(certValid.timestamp()) {
    }
    return null
    }

    public func getPrivateKeyValid(): Date {
    if (privateKeyValid != null)        {
            return new Date(privateKeyValid.timestamp()) {
    }
    return null
    }

    public func getSubjectPublicKeyAlgID(): String {
    if (subjectKeyAlgID != null)        {
            return subjectKeyAlgID.toString() {
    }
    return null
    }

    public func getSubjectPublicKey(): PublicKey {
    return subjectPublicKey
    }

    public func getKeyUsage(): Array<Bool> {
    if (keyUsage != null)        {
            return (boolean[])keyUsage.clone() {
    }
    return null
    }

    public func getExtendedKeyUsage(): HashSet {
    return keyPurposeSet
    }

    public func getMatchAllSubjectAltNames(): Bool {
    return matchAllSubjectAltNames
    }

    public func getSubjectAlternativeNames(): Collection {
    if (subjectAltNames == null) {
        return null
    }
    let returnAltNames: HashSet = HashSet()
    var returnList: Array
    let iter: Iterator = subjectAltNames.iterator()
    var obj: Array
    var data: Any
    while (iter.hasNext())        {
            obj = (List)iter.next();
            returnList = new ArrayList();
            returnList.append(obj[0]);
            data = obj[1];
            if (data instanceof byte[])
            {
                data = Arrays.clone((byte[])data);
            }
            returnList.append(data);
            returnAltNames.add(returnList) {
    }
    return returnAltNames
    }

    public func getNameConstraints(): Array<Int8> {
    throw Error()
    }

    public func getBasicConstraints(): Int64 {
    return minMaxPathLen
    }

    public func getPolicy(): HashSet {
    return policy
    }

    public func getPathToNames(): Collection {
    if (pathToNames == null) {
        return null
    }
    let returnPathToNames: HashSet = HashSet()
    var returnList: Array
    let iter: Iterator = pathToNames.iterator()
    var obj: Array
    var data: Any
    while (iter.hasNext())        {
            obj = (List)iter.next();
            returnList = new ArrayList();
            returnList.append(obj[0]);
            data = obj[1];
            if (data instanceof byte[])
            {
                data = Arrays.clone((byte[])data);
            }
            returnList.append(data);
            returnPathToNames.add(returnList) {
    }
    return returnPathToNames
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append("X509CertSelector: [\n")
    if (x509Cert != null)        {
            sb.append("  Certificate: ").append(x509Cert).append('\n') {
    }
    if (serialNumber != null)        {
            sb.append("  Serial Number: ").append(serialNumber).append('\n') {
    }
    if (issuerDN != null)        {
            sb.append("  Issuer: ").append(getIssuerAsString()).append('\n') {
    }
    if (subjectDN != null)        {
            sb.append("  Subject: ").append(getSubjectAsString()).append('\n') {
    }
    try        {
            if (subjectKeyID != null)
            {
                ASN1Object derObject = ASN1Primitive.fromByteArray(subjectKeyID);
                sb.append("  Subject Key Identifier: ")
                       .append(ASN1Dump.dumpAsString(derObject)).append('\n');
            }
            if (authorityKeyID != null)
            {
                ASN1Object derObject = ASN1Primitive.fromByteArray(authorityKeyID);
                sb.append("  Authority Key Identifier: ")
                       .append(ASN1Dump.dumpAsString(derObject)).append('\n');
            }
        }
    catch (IOException ex)        {
            sb.append(ex.getMessage()).append('\n');
        }
    if (certValid != null)        {
            sb.append("  Certificate Valid: ").append(certValid).append('\n') {
    }
    if (privateKeyValid != null)        {
            sb.append("  Private Key Valid: ").append(privateKeyValid)
                   .append('\n') {
    }
    if (subjectKeyAlgID != null)        {
            sb.append("  Subject Public Key AlgID: ")
                   .append(subjectKeyAlgID).append('\n') {
    }
    if (subjectPublicKey != null)        {
            sb.append("  Subject Public Key: ").append(subjectPublicKey)
                   .append('\n') {
    }
    if (keyUsage != null)        {
            sb.append("  Key Usage: ").append(keyUsage).append('\n') {
    }
    if (keyPurposeSet != null)        {
            sb.append("  Extended Key Usage: ").append(keyPurposeSet)
                   .append('\n') {
    }
    if (policy != null)        {
            sb.append("  Policy: ").append(policy).append('\n') {
    }
    sb.append("  matchAllSubjectAltNames flag: ")               .append(matchAllSubjectAltNames).append('\n')
    if (subjectAltNamesByte != null)        {
            sb.append("   SubjectAlternativNames: \n[");
            Iterator iter = subjectAltNamesByte.iterator();
            List obj;
            try
            {
                while (iter.hasNext())
                {
                    obj = (List)iter.next();
                    ASN1Object derObject = ASN1Primitive.fromByteArray((byte[])obj[1]); 
                    sb.append("  Type: ").append(obj[0]).append(" Data: ")
                           .append(ASN1Dump.dumpAsString(derObject)).append('\n');
                }
            }
            catch (IOException ex)
            {
                sb.append(ex.getMessage()).append('\n');
            }
            sb.append("]\n") {
    }
    if (pathToNamesByte != null)        {
            sb.append("   PathToNamesNames: \n[");
            Iterator iter = pathToNamesByte.iterator();
            List obj;
            try
            {
                while (iter.hasNext())
                {
                    obj = (List)iter.next();
                    ASN1Object derObject = ASN1Primitive.fromByteArray((byte[])obj[1]); 
                    sb.append("  Type: ").append(obj[0]).append(" Data: ")
                           .append(ASN1Dump.dumpAsString(derObject)).append('\n');
                }
            }
            catch (IOException ex)
            {
                sb.append(ex.getMessage()).append('\n');
            }
            sb.append("]\n") {
    }
    sb.append(']')
    return sb.toString()
    }

    public func match(cert: Certificate): Bool {
    var booleanArray: Array<Bool>
    var tempList: Array
    var tempIter: Iterator
    if (!(cert instanceof X509Certificate)) {
        return false
    }
    let certX509: X509Certificate = (cert as X509Certificate)
    if (x509Cert != null && !x509Cert == certX509) {
        return false
    }
    if (serialNumber != null && !serialNumber == certX509.getSerialNumber()) {
        return false
    }
    try        {
            if (issuerDNX509 != null)
            {
                if (!issuerDNX509 == PrincipalUtil.getIssuerX509Principal(certX509, true))
                {
                    return false;
                }
            }
            if (subjectDNX509 != null)
            {
                if (!subjectDNX509 == PrincipalUtil.getSubjectX509Principal(certX509, true))
                {
                    return false;
                }
            }
        }
    catch (Exception ex)        {
            return false;
        }
    if (subjectKeyID != null)        {
            byte[] data = certX509.getExtensionValue(X509Extensions.SubjectKeyIdentifier.getId());
            if (data == null)
            {
                return false;
            }
            try
            {
                byte[] testData = ASN1OctetString.getInstance(data).getOctets();
                if (!Arrays.areEqual(subjectKeyID, testData))
                {
                    return false;
                }
            }
            catch (Exception ex) {
        return false;
            }
    }
    if (authorityKeyID != null)        {
            byte[] data = certX509.getExtensionValue(X509Extensions.AuthorityKeyIdentifier.getId());
            if (data == null)
            {
                return false;
            }
            try
            {
                byte[] testData = ASN1OctetString.getInstance(data).getOctets();
                if (!Arrays.areEqual(authorityKeyID, testData))
                {
                    return false;
                }
            }
            catch (Exception ex) {
        return false;
            }
    }
    if (certValid != null)        {
            if (certX509.getNotAfter() != null
                    && certValid > certX509.getNotAfter())
            {
                return false;
            }
            if (certX509.getNotBefore() != null
                    && certValid < certX509.getNotBefore()) {
        return false;
            }
    }
    if (privateKeyValid != null)        {
            try
            {
                byte[] data = certX509.getExtensionValue(X509Extensions.PrivateKeyUsagePeriod.getId());
                if (data != null)
                {
                    // TODO fix this, Sequence contains tagged objects
                    ASN1Sequence derObject = ASN1Sequence.getInstance(
                        ASN1OctetString.getInstance(data).getOctets());
                    ASN1GeneralizedTime derDate = ASN1GeneralizedTime.getInstance(derObject.getObjectAt(0));
                    SimpleDateFormat dateF = new SimpleDateFormat("yyyyMMddHHmmssZ");
                    if (privateKeyValid < dateF.parse(derDate.timestamp()))
                    {
                        return false;
                    }
                    derDate = ASN1GeneralizedTime.getInstance(derObject.getObjectAt(1));
                    if (privateKeyValid > dateF.parse(derDate.timestamp()))
                    {
                        return false;
                    }
                }
            }
            catch (Exception ex) {
        return false;
            }
    }
    if (subjectKeyAlgID != null)        {
            try
            {
                SubjectPublicKeyInfo publicKeyInfo = SubjectPublicKeyInfo.getInstance(
                    certX509.getPublicKey().getEncoded());
                AlgorithmIdentifier algInfo = publicKeyInfo.getAlgorithmId();
                if (!algInfo.getAlgorithm().equals(subjectKeyAlgID))
                {
                    return false;
                }
            }
            catch (Exception ex) {
        return false;
            }
    }
    if (subjectPublicKeyByte != null)        {
            if (!Arrays.areEqual(subjectPublicKeyByte, certX509.getPublicKey().getEncoded())) {
        return false;
            }
    }
    if (subjectPublicKey != null)        {
            if (!subjectPublicKey == certX509.getPublicKey()) {
        return false;
            }
    }
    if (keyUsage != null)        {
            booleanArray = certX509.getKeyUsage();
            if (booleanArray != null)
            {
                for (int i = 0; i < keyUsage.size; i++)
                {
                    if (keyUsage[i]
                            && (booleanArray.size <= i || !booleanArray[i])) {
        return false;
                    }
                }
            }
    }
    if (keyPurposeSet != null && !keyPurposeSet.size == 0)        {
            try
            {
                byte[] data = certX509.getExtensionValue(X509Extensions.ExtendedKeyUsage.getId());
                if (data != null)
                {
                    ExtendedKeyUsage extendedKeyUsage = ExtendedKeyUsage.getInstance(data);
                    tempIter = keyPurposeSet.iterator();
                    while (tempIter.hasNext())
                    {
                        if (!extendedKeyUsage.hasKeyPurposeId((KeyPurposeId)tempIter.next()))
                        {
                            return false;
                        }
                    }
                }
            }
            catch (Exception ex) {
        return false;
            }
    }
    if (minMaxPathLen != -1)        {
            if (minMaxPathLen == -2 && certX509.getBasicConstraints() != -1)
            {
                return false;
            }
            if (minMaxPathLen >= 0
                    && certX509.getBasicConstraints() < minMaxPathLen) {
        return false;
            }
    }
    if (policyOID != null)        {
            try
            {
                byte[] data = certX509.getExtensionValue(X509Extensions.CertificatePolicies.getId());
                if (data == null)
                {
                    return false;
                }
                if (!policyOID.size == 0)
                {
                    ASN1Sequence seq = ASN1Sequence.getInstance(
                        ASN1OctetString.getInstance(data).getOctets());
                    Enumeration policySequence = seq.getObjects(); 
                    ASN1Sequence policyObject;
                    boolean test = false;
                    while (policySequence.hasMoreElements() && !test)
                    {
                        policyObject = (ASN1Sequence)policySequence.nextElement();
                        if (policyOID.contains(policyObject.getObjectAt(0)))
                        {
                            test = true;
                        }
                    }
                    if (!test)
                    {
                        return false;
                    }
                }
            }
            catch (Exception ex) {
        return false;
            }
    }
    if (subjectAltNamesByte != null)        {
            try
            {
                byte[] data = certX509.getExtensionValue(X509Extensions.SubjectAlternativeName.getId());
                if (data == null)
                {
                    return false;
                }
                ASN1Sequence seq = ASN1Sequence.getInstance(
                    ASN1OctetString.getInstance(data).getOctets());
                Enumeration altNamesSequence = seq.getObjects();
                boolean test = false;
                Set testSet = new HashSet(subjectAltNamesByte);
                while (altNamesSequence.hasMoreElements() && !test)
                {
                    // TODO Should this be requiring explicit tagging?
                    ASN1TaggedObject altNameObject = ASN1TaggedObject.getInstance(altNamesSequence.nextElement(),
                        BERTags.CONTEXT_SPECIFIC);
                    List testList = new ArrayList(2);
                    testList.append(altNameObject.getTagNo());
                    testList.append(altNameObject.getBaseObject().getEncoded(ASN1Encoding.DER));

                    if (testSet.remove(testList))
                    {
                        test = true;
                    }

                    if (matchAllSubjectAltNames && !testSet.size == 0)
                    {
                        test = false;
                    }
                }
                if (!test)
                {
                    return false;
                }
            }
            catch (Exception ex) {
        return false;
            }
    }
    return true
    }

    public func clone(): Any {
    try        {
            X509CertSelector copy = (X509CertSelector)super.clone();
            if (issuerDN instanceof byte[])
            {
                copy.issuerDN = ((byte[])issuerDN).clone();
            }
            if (subjectDN instanceof byte[])
            {
                copy.subjectDN = ((byte[])subjectDN).clone();
            }
            if (subjectKeyID != null)
            {
                copy.subjectKeyID = (byte[])subjectKeyID.clone();
            }
            if (authorityKeyID != null)
            {
                copy.authorityKeyID = (byte[])authorityKeyID.clone();
            }
            if (subjectPublicKeyByte != null)
            {
                copy.subjectPublicKeyByte = (byte[])subjectPublicKeyByte.clone();
            }
            if (keyUsage != null)
            {
                copy.keyUsage = (boolean[])keyUsage.clone();
            }
            if (keyPurposeSet != null)
            {
                copy.keyPurposeSet = keyPurposeSet;
            }
            if (policy != null)
            {
                copy.policy = policy;
                copy.policyOID = policyOID;
            }
            if (subjectAltNames != null)
            {
                copy.subjectAltNames = (Set)getSubjectAlternativeNames();
                Iterator iter = subjectAltNamesByte.iterator();
                List obj;
                List cloneObj;
                while (iter.hasNext())
                {
                    obj = (List)iter.next();
                    cloneObj = new ArrayList();
                    cloneObj.append(obj[0]);
                    cloneObj.append(((byte[])obj[1]).clone());
                    copy.subjectAltNamesByte.append(cloneObj);
                }
            }
            if (pathToNames != null)
            {
                copy.pathToNames = (Set)getPathToNames();
                Iterator iter = pathToNamesByte.iterator();
                List obj;
                List cloneObj;
                while (iter.hasNext())
                {
                    obj = (List)iter.next();
                    cloneObj = new ArrayList();
                    cloneObj.append(obj[0]);
                    cloneObj.append(((byte[])obj[1]).clone());
                    copy.pathToNamesByte.append(cloneObj);
                }
            }
            return copy;
        }
    catch (CloneNotSupportedException e)        {
            /* Cannot happen */
            throw new InternalError(e.toString());
        }
    }

}