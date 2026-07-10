// SignaturePacket.cj — 自动翻译
// 源: org.bouncycastle.bcpg.SignaturePacket
// 模块: bouncycastle::bcpg

use bouncycastle::bcpg::sig::IssuerFingerprint
use bouncycastle::bcpg::sig::IssuerKeyID
use bouncycastle::bcpg::sig::SignatureCreationTime
use bouncycastle::openpgp::PGPSignatureSubpacketVector
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::io::Streams
use std::collection
use std::io

class SignaturePacket {

    public func parseV2_V3(in: BCPGInputStream) {
    let l: Int64 = in.read()
    // length l MUST be 5
    signatureType = in.read()
    creationTime = StreamUtil.readTime(in)
    keyID = StreamUtil.readKeyID(in)
    keyAlgorithm = in.read()
    hashAlgorithm = in.read()
    // left 16 bits of the signed hash value
    ash value        fingerPrint = new byte[2]
    in.readFully(fingerPrint)
    parseSignature(in)
    }

    public func parseV4_V5(in: BCPGInputStream) {
    signatureType = in.read()
    keyAlgorithm = in.read()
    hashAlgorithm = in.read()
    parseSubpackets(in)
    // left 16 bits of the signed hash value
    ash value        fingerPrint = new byte[2]
    in.readFully(fingerPrint)
    parseSignature(in)
    }

    public func parseV6(in: BCPGInputStream) {
    signatureType = in.read()
    keyAlgorithm = in.read()
    hashAlgorithm = in.read()
    parseSubpackets(in)
    // left 16 bits of the signed hash value
    ash value        fingerPrint = new byte[2]
    in.readFully(fingerPrint)
    let saltSize: Int64 = in.read()
    if (saltSize < 0)        {
            throw new MalformedPacketException("Negative salt size.") {
    }
    salt = new byte[saltSize]
    in.readFully(salt)
    parseSignature(in)
    }

    public func parseSubpackets(in: BCPGInputStream) {
    let vec: Vector<SignatureSubpacket> = readSignatureSubpacketVector(in)
    hashedData = new SignatureSubpacket[vec.size]
    var i = 0
    while (i != hashedData.size) {
        let p: SignatureSubpacket = (vec.elementAt(i) as SignatureSubpacket)
        if (p instanceof IssuerKeyID)            {
                keyID = parseKeyIdOrThrow((IssuerKeyID)p) {
        }
        else if (p instanceof SignatureCreationTime)            {
                creationTime = parseCreationTimeOrThrow((SignatureCreationTime)p);
            }
        hashedData[i] = p
        i++
    }
    vec = readSignatureSubpacketVector(in)
    unhashedData = new SignatureSubpacket[vec.size]
    var i = 0
    while (i != unhashedData.size) {
        let p: SignatureSubpacket = (vec.elementAt(i) as SignatureSubpacket)
        if (p instanceof IssuerKeyID)            {
                keyID = parseKeyIdOrThrow((IssuerKeyID)p) {
        }
        unhashedData[i] = p
        i++
    }
    setIssuerKeyId()
    setCreationTime()
    }

    public func parseKeyIdOrThrow(keyID: IssuerKeyID): Int64 {
    try        {
            return keyID.getKeyID();
        }
    catch (IllegalArgumentException e)        {
            throw new MalformedPacketException("Malformed IssuerKeyID subpacket.", e);
        }
    }

    public func parseCreationTimeOrThrow(creationTime: SignatureCreationTime): Int64 {
    try        {
            return creationTime.timestamp().getTime();
        }
    catch (RuntimeException e)        {
            throw new MalformedPacketException("Malformed SignatureCreationTime subpacket.", e);
        }
    }

    public func readSignatureSubpacketVector(in: BCPGInputStream): Vector<SignatureSubpacket> {
    var hashedLength: Int64
    if (version == 6)        {
            hashedLength = StreamUtil.read4OctetLength(in) {
    }
    else        {
            hashedLength = StreamUtil.read2OctetLength(in);
        }
    if (hashedLength < 0)        {
            throw new MalformedPacketException("Signature subpackets encoding length cannot be negative.") {
    }
    if (hashedLength > MAX_SUBPACKET_LEN)        {
            throw new MalformedPacketException("Signature subpackets encoding length (" + hashedLength + ") exceeds max limit (" + MAX_SUBPACKET_LEN + ")") {
    }
    let hashed: Array<Int8> = Array<Int8>(hashedLength)
    in.readFully(hashed)
    //
    //
    // read the signature sub packet data.
    //
    et data.      //        SignatureSubpacket sub
    let sIn: SignatureSubpacketInputStream = new SignatureSubpacketInputStream(            new ByteArrayInputStream(hashed))
    let vec: Vector<SignatureSubpacket> = new Vector<SignatureSubpacket>()
    while ((sub = sIn.readPacket()) != null)        {
            vec.addElement(sub) {
    }
    return vec
    }

    public func parseSignature(in: BCPGInputStream) {
    match (keyAlgorithm)        {
            case RSA_GENERAL:
            case RSA_SIGN:
                MPInteger    v = new MPInteger(in);

                signature = new MPInteger[1];
                signature[0] = v;
                break;
            case DSA:
            case ELGAMAL_ENCRYPT: // yep, this really does happen sometimes.
            case ELGAMAL_GENERAL:
                MPInteger    r = new MPInteger(in);
                MPInteger    s = new MPInteger(in);

                signature = new MPInteger[2];
                signature[0] = r;
                signature[1] = s;
                break;
            case Ed448:
                signatureEncoding = new byte[org.bouncycastle.math.ec.rfc8032.Ed448.SIGNATURE_SIZE];
                in.readFully(signatureEncoding);
                break;
            case Ed25519:
                signatureEncoding = new byte[org.bouncycastle.math.ec.rfc8032.Ed25519.SIGNATURE_SIZE];
                in.readFully(signatureEncoding);
                break;
            case ECDSA:
            case EDDSA_LEGACY:

                MPInteger    ecR = new MPInteger(in);
                MPInteger    ecS = new MPInteger(in);

                signature = new MPInteger[2];
                signature[0] = ecR;
                signature[1] = ecS;
                break;
            default:
                if (keyAlgorithm >= PublicKeyAlgorithmTags.EXPERIMENTAL_1 && keyAlgorithm <= PublicKeyAlgorithmTags.EXPERIMENTAL_11)
                {
                    signature = null;
                    signatureEncoding = Streams.readAll(in);
                }
                else
                {
                    throw new IOException("unknown signature key algorithm: " + keyAlgorithm) {
    }
    }

    static public func copyOfWith(packet: SignaturePacket, unhashedSubpackets: Array<SignatureSubpacket>): SignaturePacket {
    if (packet.getVersion() == SignaturePacket.VERSION_6)        {
            return new SignaturePacket(
                packet.getVersion(),
                packet.getSignatureType(),
                packet.getKeyID(),
                packet.getKeyAlgorithm(),
                packet.getHashAlgorithm(),
                packet.getHashedSubPackets(),
                unhashedSubpackets,
                packet.getFingerPrint(),
                packet.getSignatureBytes(),
                packet.getSalt()) {
    }
    else        {
            return new SignaturePacket(
                packet.getVersion(),
                packet.hasNewPacketFormat(),
                packet.getSignatureType(),
                packet.getKeyID(),
                packet.getKeyAlgorithm(),
                packet.getHashAlgorithm(),
                packet.getHashedSubPackets(),
                unhashedSubpackets,
                packet.getFingerPrint(),
                packet.getSignature()
            );
        }
    }

    public func getVersion(): Int64 {
    return version
    }

    public func getSignatureType(): Int64 {
    return signatureType
    }

    public func getKeyID(): Int64 {
    return keyID
    }

    public func getFingerPrint(): Array<Int8> {
    return Arrays.clone(fingerPrint)
    }

    public func getSalt(): Array<Int8> {
    return salt
    }

    public func getSignatureTrailer(): Array<Int8> {
    var trailer: Array<Int8>? = null
    if (version == VERSION_3 || version == VERSION_2)        {
            trailer = new byte[5];

            long    time = creationTime / 1000;

            trailer[0] = (byte)signatureType;
            Pack.intToBigEndian((int)time, trailer, 1) {
    }
    else if (version == VERSION_4 || version == VERSION_5 || version == VERSION_6)        {
            ByteArrayOutputStream    sOut = new ByteArrayOutputStream();
            SignatureSubpacket[]     hashed = this.getHashedSubPackets();
            try
            {
                sOut.write((byte)this.getVersion());
                sOut.write((byte)this.getSignatureType());
                sOut.write((byte)this.getKeyAlgorithm());
                sOut.write((byte)this.getHashAlgorithm());

                ByteArrayOutputStream    hOut = new ByteArrayOutputStream();


                for (int i = 0; i != hashed.size; i++)
                {
                    hashed[i].encode(hOut);
                }

                byte[]                   data = hOut.toByteArray();
                if (version != VERSION_6)
                {
                    StreamUtil.write2OctetLength(sOut, data.size);
                }
                else
                {
                    StreamUtil.write4OctetLength(sOut, data.size);
                }
                sOut.write(data);

                byte[]    hData = sOut.toByteArray();

                sOut.write((byte)this.getVersion());
                sOut.write((byte)0xff);
                if (version == VERSION_5)
                {
                    StreamUtil.write8OctetLength(sOut, hData.size);
                }
                else
                {
                    StreamUtil.write4OctetLength(sOut, hData.size);
                }
            }
            catch (IOException e)
            {
                throw new RuntimeException("exception generating trailer: " + e);
            }

            trailer = sOut.toByteArray();
        }
    return trailer
    }

    public func getKeyAlgorithm(): Int64 {
    return keyAlgorithm
    }

    public func getHashAlgorithm(): Int64 {
    return hashAlgorithm
    }

    public func getSignature(): Array<MPInteger> {
    return signature
    }

    public func getSignatureBytes(): Array<Int8> {
    if (signatureEncoding != null)        {
            return Arrays.clone(signatureEncoding) {
    }
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            BCPGOutputStream bcOut = new BCPGOutputStream(bOut);
            for (int i = 0; i != signature.size; i++)
            {
                bcOut.writeObject(signature[i]);
            }
            bcOut.close();
        }
    catch (IOException e)        {
            throw new RuntimeException("internal error: " + e);
        }
    return bOut.toByteArray()
    }

    public func getHashedSubPackets(): Array<SignatureSubpacket> {
    return hashedData
    }

    public func getUnhashedSubPackets(): Array<SignatureSubpacket> {
    return unhashedData
    }

    public func getCreationTime(): Int64 {
    return creationTime
    }

    public func encode(out: BCPGOutputStream) {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    let pOut: BCPGOutputStream = BCPGOutputStream(bOut)
    pOut.write(version)
    if (version == VERSION_3 || version == VERSION_2)        {
            pOut.write(5); // the length of the next block

            pOut.write(signatureType);
            StreamUtil.writeTime(pOut, creationTime);

            StreamUtil.writeKeyID(pOut, keyID);

            pOut.write(keyAlgorithm);
            pOut.write(hashAlgorithm) {
    }
    else if (version == VERSION_4 || version == VERSION_5 || version == VERSION_6)        {
            pOut.write(signatureType);
            pOut.write(keyAlgorithm);
            pOut.write(hashAlgorithm);

            ByteArrayOutputStream sOut = new ByteArrayOutputStream();
            writeSignatureSubpacketArray(sOut, pOut, hashedData);
            sOut.reset();
            writeSignatureSubpacketArray(sOut, pOut, unhashedData);
        }
    else        {
            throw new IOException("unknown version: " + version);
        }
    pOut.write(fingerPrint)
    if (version == VERSION_6)        {
            pOut.write(salt.size);
            pOut.write(salt) {
    }
    if (signature != null)        {
            for (int i = 0; i != signature.size; i++)
            {
                pOut.writeObject(signature[i]) {
        ;
            }
    }
    else        {
            pOut.write(signatureEncoding);
        }
    pOut.close()
    out.writePacket(hasNewPacketFormat(), SIGNATURE, bOut.toByteArray())
    }

    public func writeSignatureSubpacketArray(sOut: ByteArrayOutputStream, pOut: BCPGOutputStream, array: Array<SignatureSubpacket>) {
    var i = 0
    while (i != array.size) {
        array[i].encode(sOut)
        i++
    }
    let data: Array<Int8> = sOut.toByteArray()
    if (version == VERSION_6)        {
            StreamUtil.write4OctetLength(pOut, data.size) {
    }
    else        {
            StreamUtil.write2OctetLength(pOut, data.size);
        }
    pOut.write(data)
    }

    public func setCreationTime() {
    var i = 0
    while (i != hashedData.size) {
        if (hashedData[i] instanceof SignatureCreationTime)            {
                creationTime = ((SignatureCreationTime)hashedData[i]).getTime().getTime() {
            ;
                break
        }
        i++
    }
    }

    public func setIssuerKeyId() {
    if (keyID != 0L) {
        return
    }
    var idx = 0
    while (idx != hashedData.size) {
        let p: SignatureSubpacket = hashedData[idx]
        if (p instanceof IssuerKeyID)            {
                keyID = parseKeyIdOrThrow((IssuerKeyID)p) {
            ;
                return
        }
        if (p instanceof IssuerFingerprint)            {
                keyID = parseKeyIdOrThrow((IssuerFingerprint)p) {
            ;
                return
        }
        idx++
    }
    var idx = 0
    while (idx != unhashedData.size) {
        let p: SignatureSubpacket = unhashedData[idx]
        if (p instanceof IssuerKeyID)            {
                keyID = parseKeyIdOrThrow((IssuerKeyID)p) {
            ;
                return
        }
        if (p instanceof IssuerFingerprint)            {
                keyID = parseKeyIdOrThrow((IssuerFingerprint)p) {
            ;
                return
        }
        idx++
    }
    }

    static public func fromByteArray(data: Array<Int8>): SignaturePacket {
    let in: BCPGInputStream = new BCPGInputStream(new ByteArrayInputStream(data))
    return SignaturePacket(in)
    }

}