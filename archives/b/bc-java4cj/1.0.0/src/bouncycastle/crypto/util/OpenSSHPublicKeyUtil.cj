// OpenSSHPublicKeyUtil.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.OpenSSHPublicKeyUtil
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::DSAParameters
use bouncycastle::crypto::params::DSAPublicKeyParameters
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECNamedDomainParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::Ed25519PublicKeyParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::math::ec::ECCurve
use std::io
use std::math

class OpenSSHPublicKeyUtil {

    static public func parsePublicKey(encoded: Array<Int8>): AsymmetricKeyParameter {
    let buffer: SSHBuffer = SSHBuffer(encoded)
    return parsePublicKey(buffer)
    }

    static public func encodePublicKey(cipherParameters: AsymmetricKeyParameter): Array<Int8> {
    if (cipherParameters == null)        {
            throw new IllegalArgumentException("cipherParameters was null.") {
    }
    if (cipherParameters instanceof RSAKeyParameters)        {
            if (cipherParameters.isPrivate())
            {
                throw new IllegalArgumentException("RSAKeyParamaters was for encryption");
            }

            RSAKeyParameters rsaPubKey = (RSAKeyParameters)cipherParameters;

            SSHBuilder builder = new SSHBuilder();
            builder.writeString(RSA);
            builder.writeBigNum(rsaPubKey.getExponent());
            builder.writeBigNum(rsaPubKey.getModulus());

            return builder.getBytes() {
    }
    else if (cipherParameters instanceof ECPublicKeyParameters)        {
            ECPublicKeyParameters publicKey = (ECPublicKeyParameters)cipherParameters;
            ECDomainParameters ec = publicKey.getParameters();

            SSHBuilder builder = new SSHBuilder();

            //
            // checked for named curve parameters..
            //

            String name = SSHNamedCurves.getNameForParameters(ec);
            if (name == null)
            {
                throw new IllegalArgumentException("unable to derive ssh curve name for " + ec.getCurve().getClass().getName());
            }

            builder.writeString(ECDSA + "-sha2-" + name); // Magic
            builder.writeString(name);
            builder.writeBlock(publicKey.getQ().getEncoded(false)); //Uncompressed
            return builder.getBytes();
        }
    else if (cipherParameters instanceof DSAPublicKeyParameters)        {
            DSAPublicKeyParameters publicKey = (DSAPublicKeyParameters)cipherParameters;
            DSAParameters dsa = publicKey.getParameters();

            SSHBuilder builder = new SSHBuilder();
            builder.writeString(DSS);
            builder.writeBigNum(dsa.getP());
            builder.writeBigNum(dsa.getQ());
            builder.writeBigNum(dsa.getG());
            builder.writeBigNum(publicKey.getY());
            return builder.getBytes();
        }
    else if (cipherParameters instanceof Ed25519PublicKeyParameters)        {
            Ed25519PublicKeyParameters publicKey = (Ed25519PublicKeyParameters)cipherParameters;

            SSHBuilder builder = new SSHBuilder();
            builder.writeString(ED_25519);
            builder.writeBlock(publicKey.getEncoded());
            return builder.getBytes();
        }
    throw new IllegalArgumentException("unable to convert " + cipherParameters.type.getName() + " to public key")
    }

}