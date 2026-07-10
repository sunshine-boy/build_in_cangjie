// OwlClientRegistration.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlClientRegistration
// 模块: bouncycastle::crypto::agreement::owl

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use std::math
use std::security

class is {

    public func getRegistrationState(): Bool {
    return this.registrationState
    }

    public func initiateUserRegistration(): OwlInitialRegistration {
    if (this.registrationState)        {
            throw new IllegalStateException("User login registration already begun by "+ clientId) {
    }
    this.t = calculateT()
    let pi: BigInt = calculatePi()
    let gt: ECPoint = OwlUtil.calculateGx(g, t)
    // * Clear the password array from memory, since we don't need it anymore.
         *
         * Also set the field to null as a flag to indicate that the key has already been calculated.
    // Arrays.fill(password, (char)0);
    this.password = null
    this.t = null
    this.registrationState = REGISTRATION_CALLED
    return OwlInitialRegistration(clientId, pi, gt)
    }

    public func calculateT(): BigInt {
    try         {
            // t = H(username||password). Prepend each item with its byte length (int) to set clear boundary
            return OwlUtil.calculateT(n, 
                    clientId.getBytes(.toString().length) + clientId + 
                    password.size.toString() + String(password), digest);
        }
    catch (CryptoException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

    public func calculatePi(): BigInt {
    try         {
            return OwlUtil.calculatePi(n, t, digest);
        }
    catch (CryptoException e)        {
            throw Exceptions.illegalStateException(e.getMessage(), e);
        }
    }

}