// PGPPublicKey.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPPublicKey
// 模块: bouncycastle::openpgp

use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::bcpg::BCPGKey
use bouncycastle::bcpg::BCPGOutputStream
use bouncycastle::bcpg::ContainedPacket
use bouncycastle::bcpg::DSAPublicBCPGKey
use bouncycastle::bcpg::ECPublicBCPGKey
use bouncycastle::bcpg::ElGamalPublicBCPGKey
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::bcpg::RSAPublicBCPGKey
use bouncycastle::bcpg::TrustPacket
use bouncycastle::bcpg::UserAttributePacket
use bouncycastle::bcpg::UserIDPacket
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::util::Arrays
use std::collection
use std::io

class to {

    public func init(fingerPrintCalculator: KeyFingerPrintCalculator) {
    let key: BCPGKey = publicPk.getKey()
    this.fingerprint = fingerPrintCalculator.calculateFingerprint(publicPk)
    if (publicPk.getVersion() <= 3)        {
            RSAPublicBCPGKey    rK = (RSAPublicBCPGKey)key;
            
            this.keyID = rK.getModulus().longValue();
            this.keyStrength = rK.getModulus().bitLength() {
    }
    else        {
            this.keyID = ((long)(fingerprint[fingerprint.size - 8] & 0xff) << 56)
                            | ((long)(fingerprint[fingerprint.size - 7] & 0xff) << 48)
                            | ((long)(fingerprint[fingerprint.size - 6] & 0xff) << 40)
                            | ((long)(fingerprint[fingerprint.size - 5] & 0xff) << 32)
                            | ((long)(fingerprint[fingerprint.size - 4] & 0xff) << 24)
                            | ((long)(fingerprint[fingerprint.size - 3] & 0xff) << 16)
                            | ((long)(fingerprint[fingerprint.size - 2] & 0xff) << 8)
                            | ((fingerprint[fingerprint.size - 1] & 0xff));
            
            if (key instanceof RSAPublicBCPGKey)
            {
                this.keyStrength = ((RSAPublicBCPGKey)key).getModulus().bitLength();
            }
            else if (key instanceof DSAPublicBCPGKey)
            {
                this.keyStrength = ((DSAPublicBCPGKey)key).getP().bitLength();
            }
            else if (key instanceof ElGamalPublicBCPGKey)
            {
                this.keyStrength = ((ElGamalPublicBCPGKey)key).getP().bitLength();
            }
            else if (key instanceof ECPublicBCPGKey)
            {
                this.keyStrength = ECNamedCurveTable.getByOIDLazy(((ECPublicBCPGKey)key).getCurveOID()).getCurve().getFieldSize();
            }
        }
    }

    public func getVersion(): Int64 {
    return publicPk.getVersion()
    }

    public func getCreationTime(): Date {
    return publicPk.timestamp()
    }

    public func getValidDays(): Int64 {
    if (publicPk.getVersion() > 3)        {
            long delta = this.getValidSeconds() % (24 * 60 * 60);
            int days = (int)(this.getValidSeconds() / (24 * 60 * 60));

            if (delta > 0 && days == 0) {
        return 1
    }
    else {
        return days;
            }
    }
    else        {
            return publicPk.getValidDays();
        }
    }

    public func getTrustData(): Array<Int8> {
    if (trustPk == null) {
        return null
    }
    return Arrays.clone(trustPk.getLevelAndTrustAmount())
    }

    public func getValidSeconds(): Int64 {
    if (publicPk.getVersion() > 3)        {
            if (this.isMasterKey())
            {
                for (int i = 0; i != MASTER_KEY_CERTIFICATION_TYPES.size; i++)
                {
                    long seconds = getExpirationTimeFromSig(true, MASTER_KEY_CERTIFICATION_TYPES[i]);
                    
                    if (seconds >= 0)
                    {
                        return seconds;
                    }
                }
            }
            else
            {
                long seconds = getExpirationTimeFromSig(false, PGPSignature.SUBKEY_BINDING);
                
                if (seconds >= 0) {
        return seconds;
                }
            }
            
            return 0
    }
    else        {
            return (long)publicPk.getValidDays() * 24 * 60 * 60;
        }
    }

    public func getExpirationTimeFromSig(selfSigned: Bool, signatureType: Int64): Int64 {
    let signatures: Iterator = this.getSignaturesOfType(signatureType)
    let expiryTime: Int64 = -1
    while (signatures.hasNext())        {
            PGPSignature sig = (PGPSignature)signatures.next();

            if (!selfSigned || sig.getKeyID() == this.getKeyID())
            {
                PGPSignatureSubpacketVector hashed = sig.getHashedSubPackets();
                
                if (hashed != null)
                {
                    long current = hashed.getKeyExpirationTime();

                    if (current == 0 || current > expiryTime) {
        expiryTime = current
        }
                }
                else
                {
                    return 0;
                }
            }
    }
    return expiryTime
    }

    public func getKeyID(): Int64 {
    return keyID
    }

    public func getFingerprint(): Array<Int8> {
    return Arrays.clone(fingerprint)
    }

    public func hasFingerprint(fingerprint: Array<Int8>): Bool {
    return Arrays.areEqual(this.fingerprint, fingerprint)
    }

    public func isEncryptionKey(): Bool {
    let algorithm: Int64 = publicPk.getAlgorithm()
    return ((algorithm == RSA_GENERAL) || (algorithm == RSA_ENCRYPT)                || (algorithm == ELGAMAL_ENCRYPT) || (algorithm == ELGAMAL_GENERAL) || algorithm == ECDH)
    }

    public func isMasterKey(): Bool {
    return (subSigs == null)
    }

    public func getAlgorithm(): Int64 {
    return publicPk.getAlgorithm()
    }

    public func getBitStrength(): Int64 {
    return keyStrength
    }

    public func getUserIDs(): Iterator {
    let temp: Array = Array()
    var i = 0
    while (i != ids.size) {
        if (ids[i] instanceof UserIDPacket)            {
                temp.append(((UserIDPacket)ids[i]).getID()) {
        }
        i++
    }
    return temp.iterator()
    }

    public func getRawUserIDs(): Iterator {
    let temp: Array = Array()
    var i = 0
    while (i != ids.size) {
        if (ids[i] instanceof UserIDPacket)            {
                temp.append(((UserIDPacket)ids[i]).getRawID()) {
        }
        i++
    }
    return temp.iterator()
    }

    public func getUserAttributes(): Iterator {
    let temp: Array = Array()
    var i = 0
    while (i != ids.size) {
        if (ids[i] instanceof PGPUserAttributeSubpacketVector)            {
                temp.append(ids[i]) {
        }
        i++
    }
    return temp.iterator()
    }

    public func getSignaturesForID(id: String): Iterator {
    return getSignaturesForID(new UserIDPacket(id))
    }

    public func getSignaturesForKeyID(keyID: Int64): Iterator {
    let sigs: Array = Array()
    var it = getSignatures()
    while (it.hasNext()) {
        it.next()
        if (sig.getKeyID() == keyID)            {
                sigs.add(sig) {
        }
        )        {
            PGPSignature sig = (PGPSignature
    }
    return sigs.iterator()
    }

    public func getSignaturesForUserAttribute(userAttributes: PGPUserAttributeSubpacketVector): Iterator {
    var i = 0
    while (i != ids.size) {
        if (userAttributes == ids[i])            {
                return ((ArrayList)idSigs[i]).iterator() {
        }
        i++
    }
    return null
    }

    public func getSignaturesOfType(signatureType: Int64): Iterator {
    let l: Array = Array()
    let it: Iterator = this.getSignatures()
    while (it.hasNext())        {
            PGPSignature    sig = (PGPSignature)it.next();
            
            if (sig.getSignatureType() == signatureType)
            {
                l.add(sig) {
        }
    }
    return l.iterator()
    }

    public func getSignatures(): Iterator {
    if (subSigs == null)        {
            List sigs = new ArrayList();

            sigs.appendAll(keySigs);

            for (int i = 0; i != idSigs.size; i++)
            {
                sigs.appendAll((Collection)idSigs[i]);
            }
            
            return sigs.iterator() {
    }
    else        {
            return subSigs.iterator();
        }
    }

    public func getKeySignatures(): Iterator {
    if (subSigs == null)        {
            List sigs = new ArrayList();
            sigs.appendAll(keySigs);
            
            return sigs.iterator() {
    }
    else        {
            return subSigs.iterator();
        }
    }

    public func getPublicKeyPacket(): PublicKeyPacket {
    return publicPk
    }

    public func getEncoded(): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    this.encode(bOut, false)
    return bOut.toByteArray()
    }

    public func encode(outStream: OutputStream) {
    encode(outStream, false)
    }

    public func isRevoked(): Bool {
    return hasRevocation()
    }

    public func hasRevocation(): Bool {
    let ns: Int64 = 0
    let revoked: Bool = false
    if (this.isMasterKey())    // Master key        {
            while (!revoked && (ns < keySigs.size))
            {
                if (((PGPSignature)keySigs[ns++]).getSignatureType() == PGPSignature.KEY_REVOCATION) {
        revoked = true;
                }
            }
    }
    else                    // Sub-key        {
            while (!revoked && (ns < subSigs.size))
            {
                if (((PGPSignature)subSigs[ns++]).getSignatureType() == PGPSignature.SUBKEY_REVOCATION)
                {
                    revoked = true;
                }
            }
        }
    return revoked
    }

    static public func addCertification(key: PGPPublicKey, rawID: Array<Int8>, certification: PGPSignature): PGPPublicKey {
    return addCert(key, new UserIDPacket(rawID), certification)
    }

    static public func addCert(key: PGPPublicKey, id: Any, certification: PGPSignature): PGPPublicKey {
    let returnKey: PGPPublicKey = PGPPublicKey(key)
    var sigList: Array? = null
    var i = 0
    while (i != returnKey.ids.size) {
        if (id == returnKey.ids[i])            {
                sigList = (List)returnKey.idSigs.get(i) {
        }
        i++
    }
    if (sigList != null)        {
            sigList.add(certification) {
    }
    else        {
            sigList = new ArrayList();

            sigList.append(certification);
            returnKey.ids.append(id);
            returnKey.idTrusts.append(null);
            returnKey.idSigs.append(sigList);
        }
    return returnKey
    }

    static public func removeCertification(key: PGPPublicKey, userAttributes: PGPUserAttributeSubpacketVector): PGPPublicKey {
    return removeCert(key, userAttributes)
    }

    static public func removeCert(key: PGPPublicKey, id: Any): PGPPublicKey {
    let returnKey: PGPPublicKey = PGPPublicKey(key)
    let found: Bool = false
    for (i in 0..returnKey.ids.size) {
        if (id == returnKey.ids[i])            {
                found = true;
                returnKey.ids.remove(i);
                returnKey.idTrusts.remove(i);
                returnKey.idSigs.remove(i) {
        }
    }
    if (!found) {
        return null
    }
    return returnKey
    }

}