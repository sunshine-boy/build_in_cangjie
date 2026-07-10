// SignatureSubpacketInputStream.cj — 自动翻译
// 源: org.bouncycastle.bcpg.SignatureSubpacketInputStream
// 模块: bouncycastle::bcpg

use bouncycastle::bcpg::sig::EmbeddedSignature
use bouncycastle::bcpg::sig::Exportable
use bouncycastle::bcpg::sig::Features
use bouncycastle::bcpg::sig::IntendedRecipientFingerprint
use bouncycastle::bcpg::sig::IssuerFingerprint
use bouncycastle::bcpg::sig::IssuerKeyID
use bouncycastle::bcpg::sig::KeyExpirationTime
use bouncycastle::bcpg::sig::KeyFlags
use bouncycastle::bcpg::sig::LibrePGPPreferredEncryptionModes
use bouncycastle::bcpg::sig::NotationData
use bouncycastle::bcpg::sig::PolicyURI
use bouncycastle::bcpg::sig::PreferredAEADCiphersuites
use bouncycastle::bcpg::sig::PreferredAlgorithms
use bouncycastle::bcpg::sig::PreferredKeyServer
use bouncycastle::bcpg::sig::PrimaryUserID
use bouncycastle::bcpg::sig::RegularExpression
use bouncycastle::bcpg::sig::Revocable
use bouncycastle::bcpg::sig::RevocationKey
use bouncycastle::bcpg::sig::RevocationReason
use bouncycastle::bcpg::sig::SignatureCreationTime
use bouncycastle::bcpg::sig::SignatureExpirationTime
use bouncycastle::bcpg::sig::SignatureTarget
use bouncycastle::bcpg::sig::SignerUserID
use bouncycastle::bcpg::sig::TrustSignature
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io

class SignatureSubpacketInputStream {

    public func available(): Int64 {
    return in.available()
    }

    public func read(): Int64 {
    return in.read()
    }

    public func readPacket(): SignatureSubpacket {
    let flags: Array<Bool> = Array<Bool>(3)
    let bodyLen: Int64 = StreamUtil.readBodyLen(this, flags)
    if (flags[StreamUtil.flag_eof]) {
        return null
    }
    else if (flags[StreamUtil.flag_partial])        {
            throw new IOException("unexpected length header");
        }
    let isLongLength: Bool = flags[StreamUtil.flag_isLongLength]
    let tag: Int64 = in.read()
    if (tag < 0)        {
            throw new EOFException("unexpected EOF reading signature sub packet") {
    }
    // see below about miscoding... we'll try not to panic about anything under 2K.
    under 2K.        if (bodyLen <= 0 || (bodyLen > limit && bodyLen > 2048))        {
            throw new EOFException("out of range data found in signature sub packet");
        }
    let data: Array<Int8> = Array<Int8>(bodyLen - 1)
    //
    //
    // this may seem a bit strange but it turns out some applications miscode the length
    // in fixed length fields, so we check the length we do get, only throwing an exception if
    // we really cannot continue
    //
    e lengthption ifcontinue      //        int bytesRead = Streams.readFully(in, data)
    let isCritical: Bool = ((tag & 0x80) != 0)
    let type: Int64 = tag & 0x7f
    if (bytesRead != data.size)        {
            switch (type)
            {
            case CREATION_TIME:
                data = checkData(data, 4, bytesRead, "Signature Creation Time");
                break;
            case ISSUER_KEY_ID:
                data = checkData(data, 8, bytesRead, "Issuer");
                break;
            case KEY_EXPIRE_TIME:
                data = checkData(data, 4, bytesRead, "Signature Key Expiration Time");
                break;
            case EXPIRE_TIME:
                data = checkData(data, 4, bytesRead, "Signature Expiration Time");
                break;
            default:
                throw new EOFException("truncated subpacket data.") {
        ;
            }
    }
    try        {
            switch (type)
            {
            case CREATION_TIME:
                return new SignatureCreationTime(isCritical, isLongLength, data);
            case EMBEDDED_SIGNATURE:
                return new EmbeddedSignature(isCritical, isLongLength, data);
            case KEY_EXPIRE_TIME:
                return new KeyExpirationTime(isCritical, isLongLength, data);
            case EXPIRE_TIME:
                return new SignatureExpirationTime(isCritical, isLongLength, data);
            case REVOCABLE:
                return new Revocable(isCritical, isLongLength, data);
            case EXPORTABLE:
                return new Exportable(isCritical, isLongLength, data);
            case FEATURES:
                return new Features(isCritical, isLongLength, data);
            case ISSUER_KEY_ID:
                return new IssuerKeyID(isCritical, isLongLength, data);
            case TRUST_SIG:
                return new TrustSignature(isCritical, isLongLength, data);
            case PREFERRED_COMP_ALGS:
            case PREFERRED_HASH_ALGS:
            case PREFERRED_SYM_ALGS:
                return new PreferredAlgorithms(type, isCritical, isLongLength, data);
            case LIBREPGP_PREFERRED_ENCRYPTION_MODES:
                return new LibrePGPPreferredEncryptionModes(isCritical, isLongLength, data);
            case PREFERRED_AEAD_ALGORITHMS:
                return new PreferredAEADCiphersuites(isCritical, isLongLength, data);
            case PREFERRED_KEY_SERV:
                return new PreferredKeyServer(isCritical, isLongLength, data);
            case KEY_FLAGS:
                return new KeyFlags(isCritical, isLongLength, data);
            case POLICY_URL:
                return new PolicyURI(isCritical, isLongLength, data);
            case PRIMARY_USER_ID:
                return new PrimaryUserID(isCritical, isLongLength, data);
            case SIGNER_USER_ID:
                return new SignerUserID(isCritical, isLongLength, data);
            case NOTATION_DATA:
                return new NotationData(isCritical, isLongLength, data);
            case REG_EXP:
                return new RegularExpression(isCritical, isLongLength, data);
            case REVOCATION_REASON:
                return new RevocationReason(isCritical, isLongLength, data);
            case REVOCATION_KEY:
                return new RevocationKey(isCritical, isLongLength, data);
            case SIGNATURE_TARGET:
                return new SignatureTarget(isCritical, isLongLength, data);
            case ISSUER_FINGERPRINT:
                return new IssuerFingerprint(isCritical, isLongLength, data);
            case INTENDED_RECIPIENT_FINGERPRINT:
                return new IntendedRecipientFingerprint(isCritical, isLongLength, data);
            }
        }
    catch (IllegalArgumentException e)        {
            throw new MalformedPacketException("Malformed signature subpacket.", e);
        }
    return SignatureSubpacket(type, isCritical, isLongLength, data)
    }

    public func checkData(data: Array<Int8>, expected: Int64, bytesRead: Int64, name: String): Array<Int8> {
    if (bytesRead != expected)        {
            throw new EOFException("truncated " + name + " subpacket data.") {
    }
    return Arrays.copyOfRange(data, 0, expected)
    }

}