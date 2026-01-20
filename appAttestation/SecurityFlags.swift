//
//  SecurityFlags.swift
//  appAttestation
//
//  iOS Compatible Version
//

import Foundation
import Security
import CryptoKit

// MARK: - Security Flags Model
struct SecurityFlags {
    var isJailbroken: Bool = false
    var isDebugMode: Bool = false
    var distributionType: Int = 0
    var customProvisioning: String?
    var iosVersion: String?
    var hardwareVersion: String?
    var deviceModel: String?
    var riskLevel: RiskLevel = .unknown
    var riskReason: String = ""
    static  var hasDeviceModelField = false
    enum RiskLevel: String {
        case safe = "SAFE"
        case low = "LOW"
        case medium = "MEDIUM"
        case high = "HIGH"
        case critical = "CRITICAL"
        case blocked = "BLOCKED"
        case unknown = "UNKNOWN"
    }
    
    enum DistributionType: Int {
        case appStore = 0
        case testFlight = 1
        case development = 4
        case enterprise = 5
        
        var description: String {
            switch self {
            case .appStore: return "App Store"
            case .testFlight: return "TestFlight"
            case .development: return "Development"
            case .enterprise: return "Enterprise/Sideloaded"
            }
        }
    }
}

// MARK: - App Attestation Security Validator
class AppAttestationSecurityValidator {
    
    // Apple OIDs
    private static let OID_SECURITY = "1.2.840.113635.100.8.5"
    private static let OID_HARDWARE = "1.2.840.113635.100.8.7"
    
    /// Extract security flags from attestation certificate
    static func extractSecurityFlags(from certificateData: Data) -> SecurityFlags {
        var flags = SecurityFlags()
        
        // iOS: SecCertificateCreateWithData is available on iOS
        guard let certificate = SecCertificateCreateWithData(nil, certificateData as CFData) else {
            print("❌ Failed to create certificate")
            flags.riskLevel = .blocked
            flags.riskReason = "Invalid certificate"
            return flags
        }
        
        // Parse security extension (OID 1.2.840.113635.100.8.5)
        if let securityExt = getExtensionValue(certificate: certificate, oid: OID_SECURITY) {
            parseSecurityExtension(securityExt, flags: &flags)
        }
        
        // Parse hardware extension (OID 1.2.840.113635.100.8.7)
        if let hardwareExt = getExtensionValue(certificate: certificate, oid: OID_HARDWARE) {
            parseHardwareExtension(hardwareExt, flags: &flags)
        }
        
        // Assess risk
        assessRisk(&flags)
        
        print("🔍 Security Assessment:")
        print("   Jailbroken: \(flags.isJailbroken)")
        print("   Debug Mode: \(flags.isDebugMode)")
        print("   Distribution: \(flags.distributionType) (\(SecurityFlags.DistributionType(rawValue: flags.distributionType)?.description ?? "Unknown"))")
        print("   iOS Version: \(flags.iosVersion ?? "N/A")")
        print("   Hardware Version: \(flags.hardwareVersion ?? "N/A")")
        print("   Risk Level: \(flags.riskLevel.rawValue)")
//        print("   Risk Level: \(flags.hasDeviceModelField")
        print("   Reason: \(flags.riskReason)")
        
        return flags
    }
    
    /// Get extension value from certificate DER using OID (iOS Compatible)
    private static func getExtensionValue(certificate: SecCertificate, oid: String) -> Data? {
        // iOS: SecCertificateCopyData is available on iOS
        let der = SecCertificateCopyData(certificate) as Data
        let extData = ASN1CertificateParser.extractExtension(oid: oid, from: der)
        
        if let data = extData {
            print("   ✅ Found extension \(oid) with \(data.count) bytes")
            // Print first 20 bytes for debugging
            let preview = data.prefix(20).map { String(format: "%02X", $0) }.joined(separator: " ")
            print("   🔍 First bytes: \(preview)")
        } else {
            print("   ❌ Extension \(oid) not found")
        }
        
        return extData
    }
    
    /// Parse OID 1.2.840.113635.100.8.5 - Security Flags
    private static func parseSecurityExtension(_ data: Data, flags: inout SecurityFlags) {
        print("   🔧 Parsing Security Extension (OID 1.2.840.113635.100.8.5)")
        print("   📦 Extension data size: \(data.count) bytes")
        
        // The data might be:
        // 1. Already a SEQUENCE (no outer OCTET STRING wrapper)
        // 2. OCTET STRING containing a SEQUENCE
        
        var parser = ASN1Parser(data: data)
        var sequenceData: Data?
        
        // Try to peek at first byte to determine structure
        if data.count > 0 {
            let firstByte = data[0]
            print("   🔍 First byte: 0x\(String(format: "%02X", firstByte))")
            
            if firstByte == 0x30 {
                // It's already a SEQUENCE
                print("   ✅ Direct SEQUENCE detected")
                sequenceData = data
            } else if firstByte == 0x04 {
                // It's an OCTET STRING wrapper
                print("   ✅ OCTET STRING wrapper detected")
                if let outerOctet = try? parser.parseOctetString() {
                    sequenceData = outerOctet
                } else {
                    print("   ❌ Failed to parse outer OCTET STRING")
                    return
                }
            } else {
                print("   ⚠️ Unexpected structure, trying as raw SEQUENCE")
                sequenceData = data
            }
        }
        
        guard let seqData = sequenceData else {
            print("   ❌ No sequence data available")
            return
        }
        
        // Parse the SEQUENCE
        parser = ASN1Parser(data: seqData)
        
        // Check if we need to parse a SEQUENCE tag or if it's already the content
        var contentData: Data = seqData
        if seqData.count > 0 && seqData[0] == 0x30 {
            if let seq = try? parser.parseSequence() {
                contentData = seq
                print("   ✅ Parsed SEQUENCE container")
            }
        }
        
        // Now parse the tagged fields
        parser = ASN1Parser(data: contentData)
        
        var fieldCount = 0
        while !parser.isAtEnd {
            if let (tag, value) = try? parser.parseTaggedObject() {
                fieldCount += 1
                print("   📍 Found field with tag: \(tag) (0x\(String(format: "%02X", tag)))")
                
                switch tag {
                case 48: // Field [137,48] = Jailbreak
                    if let intValue = parseInteger(from: value) {
                        flags.isJailbroken = (intValue == 1)
                        print("   ✅ Field 48 (Jailbreak): \(intValue) → \(flags.isJailbroken)")
                    }
                
                case 49: // Field [137,49] = Sometimes another flag
                    print("   ℹ️ Field 49: Skipping")
                    
                case 50: // Field [137,50] = Sometimes another flag
                    print("   ℹ️ Field 50: Skipping")
                    
                case 51: // Field [137,51] = Debug Mode
                    if let intValue = parseInteger(from: value) {
                        flags.isDebugMode = (intValue == 1)
                        print("   ✅ Field 51 (Debug Mode): \(intValue) → \(flags.isDebugMode)")
                    }
                    
                case 52: // Field [137,52] = App ID
                    if let strValue = parseString(from: value) {
                        print("   ℹ️ Field 52 (App ID): \(strValue)")
                    }
                    
                case 53: // Field [137,53] = Sometimes custom field
                    if let data = parseRawData(from: value) {
                        if let strValue = String(data: data, encoding: .utf8) {
                            print("   ℹ️ Field 53: \(strValue)")
                        }
                    }
                    
                case 54: // Field [137,54] = Distribution Type
                    if let intValue = parseInteger(from: value) {
                        flags.distributionType = intValue
                        print("   ✅ Field 54 (Distribution): \(intValue)")
                    }
                    
                case 60: // Field [137,60] = Custom Provisioning
                    if let strValue = parseString(from: value) {
                        flags.customProvisioning = strValue
                        print("   ✅ Field 60 (Custom Provisioning): '\(strValue)'")
                    }
                    
                default:
                    print("   ⚠️ Unknown tag: \(tag)")
                    break
                }
            } else {
                // Can't parse more, break
                break
            }
        }
        
        print("   📊 Parsed \(fieldCount) fields from security extension")
    }
    
    /// Parse OID 1.2.840.113635.100.8.7 - Hardware Info
    private static func parseHardwareExtension(_ data: Data, flags: inout SecurityFlags) {
        print("   🔧 Parsing Hardware Extension (OID 1.2.840.113635.100.8.7)")
        print("   📦 Extension data size: \(data.count) bytes")
        
        var parser = ASN1Parser(data: data)
        var sequenceData: Data?
        
        // Try to peek at first byte to determine structure
        if data.count > 0 {
            let firstByte = data[0]
            print("   🔍 First byte: 0x\(String(format: "%02X", firstByte))")
            
            if firstByte == 0x30 {
                // It's already a SEQUENCE
                print("   ✅ Direct SEQUENCE detected")
                sequenceData = data
            } else if firstByte == 0x04 {
                // It's an OCTET STRING wrapper
                print("   ✅ OCTET STRING wrapper detected")
                if let outerOctet = try? parser.parseOctetString() {
                    sequenceData = outerOctet
                } else {
                    print("   ❌ Failed to parse outer OCTET STRING")
                    return
                }
            } else {
                print("   ⚠️ Unexpected structure, trying as raw SEQUENCE")
                sequenceData = data
            }
        }
        
        guard let seqData = sequenceData else {
            print("   ❌ No sequence data available")
            return
        }
        
        // Parse the SEQUENCE
        parser = ASN1Parser(data: seqData)
        
        // Check if we need to parse a SEQUENCE tag or if it's already the content
        var contentData: Data = seqData
        if seqData.count > 0 && seqData[0] == 0x30 {
            if let seq = try? parser.parseSequence() {
                contentData = seq
                print("   ✅ Parsed SEQUENCE container")
            }
        }
        
        // Now parse the tagged fields
        parser = ASN1Parser(data: contentData)
          // ⬅️ ADD THIS

        var fieldCount = 0
        while !parser.isAtEnd {
            if let (tag, value) = try? parser.parseTaggedObject() {
                fieldCount += 1
                print("   📍 Found field with tag: \(tag)")
                
                switch tag {
                case 8: // Sometimes field 120 is encoded as 8
                    fallthrough
                case 120: // Field -118,120 = iOS Version
                    if let strValue = parseString(from: value) {
                        flags.iosVersion = strValue
                        print("   ✅ Field 120 (iOS Version): \(strValue)")
                    }
                
                case 11: // Sometimes field 123 is encoded as 11
                    fallthrough
                case 123: // Field -118,123 = Device Model
                    if let strValue = parseString(from: value) {
                        flags.deviceModel = strValue
                        print("   ✅ Field 123 (Device Model): \(strValue)")
                    }
                    
                case 12: // Sometimes field 124 is encoded as 12
                    fallthrough
                case 123:  // Field 123 = Device Model Code
                    SecurityFlags.hasDeviceModelField = true      // ⬅️ CRITICAL
                           if let strValue = parseString(from: value) {
                               flags.deviceModel = strValue
                               print("   ✅ Field 123 (Device Model): \(strValue)")
                           }
                case 124: // Field -118,124 = Hardware Version
                    if let strValue = parseString(from: value) {
                        flags.hardwareVersion = strValue
                        print("   ✅ Field 124 (Hardware Version): \(strValue)")
                    }
                    
                default:
                    print("   ⚠️ Unknown tag: \(tag)")
                    break
                }
            } else {
                break
            }
        }
        
        print("   📊 Parsed \(fieldCount) fields from hardware extension")
    }
    
    /// Parse integer from ASN.1 data
    private static func parseInteger(from data: Data) -> Int? {
        var parser = ASN1Parser(data: data)
        
        // Try direct integer
        if let value = try? parser.parseInteger() {
            return value
        }
        
        // Try sequence containing integer
        if let seqData = try? parser.parseSequence() {
            var seqParser = ASN1Parser(data: seqData)
            if let value = try? seqParser.parseInteger() {
                return value
            }
        }
        
        return nil
    }
    
    /// Parse string from ASN.1 data
    private static func parseString(from data: Data) -> String? {
        var parser = ASN1Parser(data: data)
        
        // Try direct octet string
        if let octet = try? parser.parseOctetString(),
           let str = String(data: octet, encoding: .utf8) {
            return str
        }
        
        // Try sequence containing octet string
        if let seqData = try? parser.parseSequence() {
            var seqParser = ASN1Parser(data: seqData)
            if let octet = try? seqParser.parseOctetString(),
               let str = String(data: octet, encoding: .utf8) {
                return str
            }
        }
        
        // Try as raw data (might already be the string)
        if let str = String(data: data, encoding: .utf8) {
            return str
        }
        
        return nil
    }
    
    /// Parse raw data from value
    private static func parseRawData(from data: Data) -> Data? {
        var parser = ASN1Parser(data: data)
        
        // Try as octet string first
        if let octet = try? parser.parseOctetString() {
            return octet
        }
        
        // Try as sequence
        if let seq = try? parser.parseSequence() {
            return seq
        }
        
        // Return as-is
        return data
    }
    
    /// Assess overall risk level
    private static func assessRisk(_ flags: inout SecurityFlags) {
        var reason = ""
        
        // CRITICAL: Jailbroken device
        if flags.isJailbroken {
            flags.riskLevel = .critical
            reason += "Device is jailbroken. "
        }
        
        // BLOCKED: Jailbroken + Sideloaded
        if flags.isJailbroken && flags.distributionType == 5 {
            flags.riskLevel = .blocked
            reason += "Jailbroken device with sideloaded IPA - REVERSE ENGINEERED. "
        }
        
        // BLOCKED: Sideloaded with custom provisioning
        if flags.distributionType == 5,
           let provisioning = flags.customProvisioning,
           provisioning.contains("sks") {
            flags.riskLevel = .blocked
            reason += "Sideloaded IPA with custom provisioning - REVERSE ENGINEERED. "
        }
        
        // HIGH: Debug mode with sideload
        if flags.isDebugMode && flags.distributionType >= 5 {
            if flags.riskLevel == .unknown {
                flags.riskLevel = .high
            }
            reason += "Debug mode enabled with sideloaded distribution. "
        }
        
        // MEDIUM: Development with suspicious patterns
        if flags.distributionType == 4 {
            if flags.hardwareVersion == nil || flags.hardwareVersion == "0" {
                if flags.riskLevel == .unknown {
                    flags.riskLevel = .medium
                }
                reason += "Development build with missing hardware info. "
            } else {
                if flags.riskLevel == .unknown {
                    flags.riskLevel = .low
                }
                reason += "Legitimate development build. "
            }
        }
        
        // LOW: TestFlight
        if flags.distributionType == 1 {
            if flags.riskLevel == .unknown {
                flags.riskLevel = .low
                reason += "TestFlight distribution. "
            }
        }
        
        // SAFE: App Store
        if flags.distributionType == 0 {
            if flags.riskLevel == .unknown {
                flags.riskLevel = .safe
                reason += "App Store distribution. "
            }
        }
        
        // Default to HIGH
        if flags.riskLevel == .unknown {
            flags.riskLevel = .high
            reason += "Unknown distribution pattern. "
        }
        
        flags.riskReason = reason.trimmingCharacters(in: .whitespaces)
    }
    
    /// Check if request should be blocked
    static func shouldBlock(_ flags: SecurityFlags) -> Bool {
        return flags.riskLevel == .blocked || flags.riskLevel == .critical
    }
}

// MARK: - ASN.1 Parser
struct ASN1Parser {
    private let data: Data
    private var offset: Int = 0
    
    init(data: Data) {
        self.data = data
    }
    
    var isAtEnd: Bool {
        return offset >= data.count
    }
    
    mutating func parseTaggedObject() throws -> (tag: Int, value: Data)? {
        guard offset < data.count else { return nil }
        
        let tagByte = data[offset]
        
        // Check if it's a context-specific tag (high bit set)
        guard (tagByte & 0x80) != 0 else {
            // Not a tagged object
            return nil
        }
        
        offset += 1
        
        var tag: Int
        
        // Apple uses different tag encodings in their attestation extensions:
        // 1. Single byte: 0xA4, 0xAA, etc. (standard ASN.1)
        // 2. Two byte: 0xBF 0x89 0x30 (BF 89 = context-specific, next byte is tag)
        // 3. Two byte: 0x89 0x30 (89 = context-specific, next byte is tag)
        
        if tagByte == 0xBF {
            // Apple's extended format: BF XX YY
            // XX is usually 89 or 8A
            // YY is the actual field number
            guard offset < data.count else { return nil }
            let secondByte = data[offset]
            offset += 1
            
            if secondByte == 0x89 || secondByte == 0x8A {
                // Next byte is the actual tag
                guard offset < data.count else { return nil }
                tag = Int(data[offset])
                offset += 1
            } else {
                // Treat second byte as tag
                tag = Int(secondByte)
            }
        } else if tagByte == 0x89 || tagByte == 0x8A {
            // Direct Apple format: 89 XX or 8A XX
            guard offset < data.count else { return nil }
            tag = Int(data[offset])
            offset += 1
        } else {
            // Standard ASN.1 tag encoding
            tag = Int(tagByte & 0x1F)
            
            // High-tag-number form (tag == 31 means multi-byte tag)
            if tag == 0x1F {
                tag = 0
                while offset < data.count {
                    let nextByte = data[offset]
                    offset += 1
                    tag = (tag << 7) | Int(nextByte & 0x7F)
                    if (nextByte & 0x80) == 0 {
                        break
                    }
                }
            }
        }
        
        guard let length = try? parseLength() else {
            return nil
        }
        
        guard offset + length <= data.count else {
            return nil
        }
        
        let value = data.subdata(in: offset..<(offset + length))
        offset += length
        
        return (tag, value)
    }
    
    mutating func parseSequence() throws -> Data {
        guard offset < data.count else {
            throw ASN1Error.invalidData
        }
        
        let tag = data[offset]
        guard tag == 0x30 else { // SEQUENCE tag
            throw ASN1Error.invalidTag
        }
        offset += 1
        
        let length = try parseLength()
        guard offset + length <= data.count else {
            throw ASN1Error.invalidLength
        }
        
        let value = data.subdata(in: offset..<(offset + length))
        offset += length
        
        return value
    }
    
    mutating func parseOctetString() throws -> Data {
        guard offset < data.count else {
            throw ASN1Error.invalidData
        }
        
        let tag = data[offset]
        guard tag == 0x04 else { // OCTET STRING tag
            throw ASN1Error.invalidTag
        }
        offset += 1
        
        let length = try parseLength()
        guard offset + length <= data.count else {
            throw ASN1Error.invalidLength
        }
        
        let value = data.subdata(in: offset..<(offset + length))
        offset += length
        
        return value
    }
    
    mutating func parseInteger() throws -> Int {
        guard offset < data.count else {
            throw ASN1Error.invalidData
        }
        
        let tag = data[offset]
        guard tag == 0x02 else { // INTEGER tag
            throw ASN1Error.invalidTag
        }
        offset += 1
        
        let length = try parseLength()
        guard offset + length <= data.count else {
            throw ASN1Error.invalidLength
        }
        
        var value = 0
        for i in 0..<length {
            value = (value << 8) | Int(data[offset + i])
        }
        offset += length
        
        return value
    }
    
    mutating func parseAny() throws -> Data {
        let start = offset
        _ = try parseLengthPrefixed()
        return data.subdata(in: start..<offset)
    }
    
    mutating func parseLengthPrefixed() throws {
        guard offset < data.count else { throw ASN1Error.invalidData }
        offset += 1
        let length = try parseLength()
        offset += length
    }
    
    mutating func parseOID() throws -> String {
        guard offset < data.count else { throw ASN1Error.invalidData }
        guard data[offset] == 0x06 else { throw ASN1Error.invalidTag }
        offset += 1
        let length = try parseLength()
        guard offset + length <= data.count else { throw ASN1Error.invalidLength }
        let oidData = data.subdata(in: offset..<(offset + length))
        offset += length
        return decodeOID(oidData)
    }
    
    mutating func parseBoolean() throws {
        guard offset < data.count else { throw ASN1Error.invalidData }
        guard data[offset] == 0x01 else { throw ASN1Error.invalidTag }
        offset += 1
        let length = try parseLength()
        offset += length
    }
    
    private func decodeOID(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        
        var values: [Int] = []
        let first = Int(data[0])
        values.append(first / 40)
        values.append(first % 40)
        
        var value = 0
        for b in data.dropFirst() {
            value = (value << 7) | Int(b & 0x7F)
            if (b & 0x80) == 0 {
                values.append(value)
                value = 0
            }
        }
        return values.map(String.init).joined(separator: ".")
    }
    
    private mutating func parseLength() throws -> Int {
        guard offset < data.count else {
            throw ASN1Error.invalidLength
        }
        
        let firstByte = data[offset]
        offset += 1
        
        if (firstByte & 0x80) == 0 {
            // Short form
            return Int(firstByte)
        } else {
            // Long form
            let numBytes = Int(firstByte & 0x7F)
            guard offset + numBytes <= data.count else {
                throw ASN1Error.invalidLength
            }
            
            var length = 0
            for i in 0..<numBytes {
                length = (length << 8) | Int(data[offset + i])
            }
            offset += numBytes
            
            return length
        }
    }
    
    enum ASN1Error: Error {
        case invalidData
        case invalidTag
        case invalidLength
    }
}

// MARK: - ASN.1 Certificate Extension Parser (iOS Compatible)
enum ASN1CertificateParser {
    
    /// Extracts X.509 extension value by OID
    static func extractExtension(oid: String, from der: Data) -> Data? {
        var parser = ASN1Parser(data: der)
        
        // Certificate ::= SEQUENCE
        guard let certSeq = try? parser.parseSequence() else { return nil }
        
        var certParser = ASN1Parser(data: certSeq)
        
        // TBSCertificate ::= SEQUENCE
        guard let tbs = try? certParser.parseSequence() else { return nil }
        
        var tbsParser = ASN1Parser(data: tbs)
        
        // Skip version if present [0]
        _ = try? tbsParser.parseTaggedObject()
        
        // Skip serial, signature, issuer, validity, subject, SPKI
        for _ in 0..<6 {
            _ = try? tbsParser.parseAny()
        }
        
        // Optional extensions [3]
        guard let (tag, extData) = try? tbsParser.parseTaggedObject(),
              tag == 3 else {
            return nil
        }
        
        var extParser = ASN1Parser(data: extData)
        guard let extensionsSeq = try? extParser.parseSequence() else { return nil }
        
        var seqParser = ASN1Parser(data: extensionsSeq)
        
        while !seqParser.isAtEnd {
            guard let ext = try? seqParser.parseSequence() else { break }
            var e = ASN1Parser(data: ext)
            
            guard let extOID = try? e.parseOID(),
                  extOID == oid else { continue }
            
            // Optional critical
            _ = try? e.parseBoolean()
            
            // OCTET STRING (actual extension value)
            return try? e.parseOctetString()
        }
        
        return nil
    }
}

// MARK: - Main Validation Function
/// Use this function in your app to validate attestation
func validateAppAttestation(certificateBytes: [Int8]) -> Bool {
    // Convert Int8 array to Data
    let certData = Data(certificateBytes.map { UInt8(bitPattern: $0) })
    
    // Extract security flags
    let flags = AppAttestationSecurityValidator.extractSecurityFlags(from: certData)
    
    // Check if should block
    if AppAttestationSecurityValidator.shouldBlock(flags) {
        print("🔴 SECURITY ALERT: \(flags.riskReason)")
        print("🚫 Request BLOCKED")
        return false
    }
    
    if flags.riskLevel == .high {
        print("⚠️ WARNING: High risk device - \(flags.riskReason)")
        // You can choose to allow or block HIGH risk
        // For banking apps, consider blocking HIGH risk too
    }
    
    print("✅ Security validation passed")
    return true
}

// MARK: - Debug Helper
extension AppAttestationSecurityValidator {
    
    /// Debug function to inspect raw extension data
    static func debugExtension(from certificateData: Data, oid: String) {
        print("\n" + String(repeating: "=", count: 70))
        print("🔍 DEBUG: Inspecting OID \(oid)")
        print(String(repeating: "=", count: 70))
        
        guard let certificate = SecCertificateCreateWithData(nil, certificateData as CFData) else {
            print("❌ Failed to create certificate")
            return
        }
        
        let der = SecCertificateCopyData(certificate) as Data
        guard let extData = ASN1CertificateParser.extractExtension(oid: oid, from: der) else {
            print("❌ Extension not found")
            return
        }
        
        print("✅ Extension found: \(extData.count) bytes")
        print("\n📦 Raw hex dump:")
        
        // Print hex dump
        for i in stride(from: 0, to: extData.count, by: 16) {
            let chunk = extData[i..<min(i+16, extData.count)]
            let hex = chunk.map { String(format: "%02X", $0) }.joined(separator: " ")
            let ascii = chunk.map { (32...126).contains($0) ? Character(UnicodeScalar($0)) : "." }.map(String.init).joined()
            print(String(format: "%04X: %-48s  %@", i, hex, ascii))
        }
        
        // Try to parse
        print("\n🔧 Attempting to parse structure:")
        var parser = ASN1Parser(data: extData)
        
        if extData.count > 0 {
            let firstByte = extData[0]
            print("First byte: 0x\(String(format: "%02X", firstByte))")
            
            switch firstByte {
            case 0x04:
                print("Type: OCTET STRING")
                if let inner = try? parser.parseOctetString() {
                    print("Inner data: \(inner.count) bytes")
                    if inner.count > 0 {
                        print("Inner first byte: 0x\(String(format: "%02X", inner[0]))")
                    }
                }
            case 0x30:
                print("Type: SEQUENCE")
                if let seq = try? parser.parseSequence() {
                    print("Sequence content: \(seq.count) bytes")
                }
            default:
                print("Type: Unknown (0x\(String(format: "%02X", firstByte)))")
            }
        }
        
        print(String(repeating: "=", count: 70) + "\n")
    }
}

// MARK: - Example Usage
/*
 // BASIC USAGE: Validate from certificate bytes
 let certificateBytes: [Int8] = [48,-126,3,-60,48,-126,3,74,-96,3,2,1,2,2,6,1,-101,-44,-49,-100,42,...]
 let isValid = validateAppAttestation(certificateBytes: certificateBytes)
 
 if !isValid {
     print("Blocking request due to security violation")
 }
 
 // DEBUG MODE: Inspect extensions if parsing fails
 let certData = Data(certificateBytes.map { UInt8(bitPattern: $0) })
 
 // Debug security extension
 AppAttestationSecurityValidator.debugExtension(
     from: certData,
     oid: "1.2.840.113635.100.8.5"
 )
 
 // Debug hardware extension
 AppAttestationSecurityValidator.debugExtension(
     from: certData,
     oid: "1.2.840.113635.100.8.7"
 )
 */
