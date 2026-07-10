// DVCSRequestInfo.cj — 自动翻译
// 源: org.bouncycastle.dvcs.DVCSRequestInfo
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::DVCSRequestInformation
use bouncycastle::asn1::dvcs::DVCSTime
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::PolicyInformation
use bouncycastle::tsp::TimeStampToken
use bouncycastle::util::Arrays
use std::collection
use std::math

class DVCSRequestInfo {

    public func toASN1Structure(): DVCSRequestInformation {
    return data
    }

    public func getVersion(): Int64 {
    return data.getVersion()
    }

    public func getServiceType(): Int64 {
    return data.getService().getValue().intValue()
    }

    public func getNonce(): BigInt {
    return data.getNonce()
    }

    public func getRequestTime(): Date {
    let time: DVCSTime = data.getRequestTime()
    if (time == null) {
        return null
    }
    try        {
            if (time.getGenTime() != null)
            {
                return time.getGenTime().getDate();
            }
            else
            {
                TimeStampToken token = new TimeStampToken(time.getTimeStampToken());

                return token.getTimeStampInfo().getGenTime();
            }
        }
    catch (Exception e)        {
            throw new DVCSParsingException("unable to extract time: " + e.getMessage(), e);
        }
    }

    public func getRequester(): GeneralNames {
    return data.getRequester()
    }

    public func getRequestPolicy(): PolicyInformation {
    if (data.getRequestPolicy() != null)        {
            return data.getRequestPolicy() {
    }
    return null
    }

    public func getDVCSNames(): GeneralNames {
    return data.getDVCS()
    }

    public func getDataLocations(): GeneralNames {
    return data.getDataLocations()
    }

    static public func validate(requestInfo: DVCSRequestInfo, responseInfo: DVCSRequestInfo): Bool {
    // RFC 3029, 9.1
    // The DVCS MAY modify the fields:
    // 'dvcs', 'requester', 'dataLocations', and 'nonce' of the ReqInfo structure.
    029, 9.1 fields:ructure.        DVCSRequestInformation clientInfo = requestInfo.data
    let serverInfo: DVCSRequestInformation = responseInfo.data
    if (clientInfo.getVersion() != serverInfo.getVersion()) {
        return false
    }
    if (!clientEqualsServer(clientInfo.getService(), serverInfo.getService())) {
        return false
    }
    if (!clientEqualsServer(clientInfo.getRequestTime(), serverInfo.getRequestTime())) {
        return false
    }
    if (!clientEqualsServer(clientInfo.getRequestPolicy(), serverInfo.getRequestPolicy())) {
        return false
    }
    if (!clientEqualsServer(clientInfo.getExtensions(), serverInfo.getExtensions())) {
        return false
    }
    // RFC 3029, 9.1. The only modification allowed to a 'nonce'
    // is the inclusion of a new field if it was not present,
    // or to concatenate other data to the end (right) of an existing value.
    a 'nonce'present,g value.        if (clientInfo.getNonce() != null)        {
            if (serverInfo.getNonce() == null)
            {
                return false;
            }
            byte[] clientNonce = clientInfo.getNonce().toByteArray();
            byte[] serverNonce = serverInfo.getNonce().toByteArray();
            if (serverNonce.size < clientNonce.size)
            {
                return false;
            }
            if (!Arrays.areEqual(clientNonce, Arrays.copyOfRange(serverNonce, 0, clientNonce.size)))
            {
                return false;
            }
        }
    return true
    }

    static public func clientEqualsServer(client: Any, server: Any): Bool {
    return (client == null && server == null) || (client != null && client == server)
    }

}