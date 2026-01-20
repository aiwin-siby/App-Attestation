//
//  AttestationJSONParser.swift
//  appAttestation
//
//  Created by Protectt-108 on 20/01/26.
//


//
//  AttestationJSONParser.swift
//  Parse attestation from backend JSON response
//

import Foundation

// MARK: - Complete Attestation Parser
class AttestationJSONParser {
    
    /// Parse the JSON string from your backend logs
    /// Input: The exact JSON string you showed in your logs
    /// Output: SecurityFlags with risk assessment
    static func parseAndValidate(jsonString: String) -> SecurityFlags {
        
        print("🔍 Parsing Attestation JSON...")
        
        // Convert string to data
        guard let jsonData = jsonString.data(using: .utf8) else {
            print("❌ Failed to convert string to data")
            return createBlockedFlags(reason: "Invalid JSON string")
        }
        
        // Parse JSON
        guard let json = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any] else {
            print("❌ Failed to parse JSON")
            return createBlockedFlags(reason: "JSON parsing failed")
        }
        
        return parseAndValidate(jsonDict: json)
    }
    
    /// Parse from dictionary (if you already have parsed JSON)
    static func parseAndValidate(jsonDict: [String: Any]) -> SecurityFlags {
        
        print("🔍 Extracting certificate from JSON structure...")
        
        // Navigate: root -> _children -> attStmt -> _children -> x5c -> _children -> [0] -> _data
        guard let children = jsonDict["_children"] as? [String: Any],
              let attStmt = children["attStmt"] as? [String: Any],
              let attStmtChildren = attStmt["_children"] as? [String: Any],
              let x5c = attStmtChildren["x5c"] as? [String: Any],
              let x5cChildren = x5c["_children"] as? [[String: Any]],
              let firstCert = x5cChildren.first,
              let certDataArray = firstCert["_data"] as? [Int] else {
            print("❌ Failed to extract certificate from JSON structure")
            return createBlockedFlags(reason: "Invalid attestation structure")
        }
        
        print("✅ Found certificate with \(certDataArray.count) bytes")
        
        // Convert [Int] to Data
        // The JSON has Int values (can be negative), we need to convert to UInt8
        let certBytes = certDataArray.map { UInt8(truncatingIfNeeded: $0) }
        let certData = Data(certBytes)
        
        print("📄 Certificate Data Size: \(certData.count) bytes")
        
        // Validate the certificate
        let flags = AppAttestationSecurityValidator.extractSecurityFlags(from: certData)
        
        return flags
    }
    
    /// Helper to create blocked flags
    private static func createBlockedFlags(reason: String) -> SecurityFlags {
        var flags = SecurityFlags()
        flags.riskLevel = .blocked
        flags.riskReason = reason
        return flags
    }
}

// MARK: - Example Usage

extension AttestationJSONParser {
    
    /// Example: Test with the exact data from your logs
    static func testWithRealData() {
        
        print("\n" + String(repeating: "=", count: 70))
        print("TESTING WITH REAL ATTESTATION DATA FROM YOUR LOGS")
        print(String(repeating: "=", count: 70))
        
        // This is the EXACT JSON structure from your Device 3 log
        // (The jailbroken device with custom provisioning)
        let jsonString = """
        {"_children":{"fmt":{"_value":"apple-appattest"},"attStmt":{"_children":{"x5c":{"_children":[{"_data":[48,-126,3,-119,48,-126,3,14,-96,3,2,1,2,2,6,1,-101,-44,-58,111,83,48,10,6,8,42,-122,72,-50,61,4,3,2,48,79,49,35,48,33,6,3,85,4,3,12,26,65,112,112,108,101,32,65,112,112,32,65,116,116,101,115,116,97,116,105,111,110,32,67,65,32,49,49,19,48,17,6,3,85,4,10,12,10,65,112,112,108,101,32,73,110,99,46,49,19,48,17,6,3,85,4,8,12,10,67,97,108,105,102,111,114,110,105,97,48,30,23,13,50,54,48,49,49,56,48,53,52,50,49,51,90,23,13,50,54,49,50,48,53,50,51,51,48,49,51,90,48,-127,-111,49,73,48,71,6,3,85,4,3,12,64,99,98,97,100,54,54,97,49,51,56,54,57,50,52,98,53,99,48,101,57,55,55,49,53,102,53,97,53,48,101,102,56,48,51,55,52,101,99,100,102,101,101,49,55,100,49,48,100,98,98,51,52,100,53,54,57,100,97,49,102,48,52,51,49,49,26,48,24,6,3,85,4,11,12,17,65,65,65,32,67,101,114,116,105,102,105,99,97,116,105,111,110,49,19,48,17,6,3,85,4,10,12,10,65,112,112,108,101,32,73,110,99,46,49,19,48,17,6,3,85,4,8,12,10,67,97,108,105,102,111,114,110,105,97,48,89,48,19,6,7,42,-122,72,-50,61,2,1,6,8,42,-122,72,-50,61,3,1,7,3,66,0,4,-43,-98,-36,-38,111,-80,55,71,-111,-61,-65,-81,-6,72,-95,-63,101,8,25,24,32,-80,-52,-32,50,21,-125,-41,-81,-12,71,-122,-127,-67,-30,55,49,59,-105,111,-91,-82,14,-66,64,-37,-72,12,52,105,-116,58,27,13,-30,-48,-20,102,109,65,123,25,-37,-69,-93,-126,1,-111,48,-126,1,-115,48,12,6,3,85,29,19,1,1,-1,4,2,48,0,48,14,6,3,85,29,15,1,1,-1,4,4,3,2,4,-16,48,-127,-14,6,9,42,-122,72,-122,-9,99,100,8,5,4,-127,-128,48,126,-92,3,2,1,10,-65,-119,48,3,2,1,1,-65,-119,49,3,2,1,0,-65,-119,50,3,2,1,1,-65,-119,51,3,2,1,1,-65,-119,52,31,4,29,67,68,56,57,66,66,52,89,50,89,46,99,111,109,46,100,101,109,111,46,77,121,66,97,110,107,65,112,112,-91,6,4,4,115,107,115,32,-65,-119,54,3,2,1,5,-65,-119,55,3,2,1,0,-65,-119,57,3,2,1,0,-65,-119,58,3,2,1,0,-65,-119,59,3,2,1,0,-86,3,2,1,0,-65,-119,60,6,2,4,115,107,115,32]}]}]}}}}
        """
        
        let flags = AttestationJSONParser.parseAndValidate(jsonString: jsonString)
        
        print("\n" + String(repeating: "=", count: 70))
        print("RESULTS")
        print(String(repeating: "=", count: 70))
        print("Risk Level: \(flags.riskLevel.rawValue)")
        print("Jailbroken: \(flags.isJailbroken)")
        print("Debug Mode: \(flags.isDebugMode)")
        print("Distribution: \(flags.distributionType) (\(SecurityFlags.DistributionType(rawValue: flags.distributionType)?.description ?? "Unknown"))")
        print("Custom Provisioning: \(flags.customProvisioning ?? "None")")
        print("iOS Version: \(flags.iosVersion ?? "N/A")")
        print("Reason: \(flags.riskReason)")
        print("\n" + String(repeating: "=", count: 70))
        
        if AppAttestationSecurityValidator.shouldBlock(flags) {
            print("🚫 VERDICT: BLOCK THIS REQUEST")
        } else {
            print("✅ VERDICT: ALLOW THIS REQUEST")
        }
        print(String(repeating: "=", count: 70) + "\n")
    }
}

// MARK: - Integration in Your App

extension AttestationJSONParser {
    
    /// Use this in your actual app code
    /// Call this function when you receive the attestation response
    static func validateRequest(attestationJSON: String) -> Bool {
        
        // Parse and validate
        let flags = parseAndValidate(jsonString: attestationJSON)
        
        // Log the results
        print("🔐 Attestation Validation Results:")
        print("   Risk Level: \(flags.riskLevel.rawValue)")
        print("   Jailbroken: \(flags.isJailbroken)")
        print("   Distribution: \(SecurityFlags.DistributionType(rawValue: flags.distributionType)?.description ?? "Unknown")")
        print("   Reason: \(flags.riskReason)")
        
        // Decision logic
        let shouldBlock = AppAttestationSecurityValidator.shouldBlock(flags)
        
        if shouldBlock {
            print("🚫 REQUEST BLOCKED")
            // Here you can:
            // - Show error to user
            // - Log the attempt
            // - Send alert to your backend
            return false
        } else {
            print("✅ REQUEST ALLOWED")
            return true
        }
    }
}

// MARK: - Quick Test Function
/// Run this to test with your exact data
func testAttestationParsing() {
    AttestationJSONParser.testWithRealData()
}

// MARK: - Usage in Your ViewController or Network Layer

/*
 Example 1: Parse from JSON string received from backend
 
 let jsonString = """
 {"_children":{"fmt":{"_value":"apple-appattest"},"attStmt":{"_children":{"x5c":{"_children":[{"_data":[48,-126,3,-119,...]}]}}}}}
 """
 
 let isValid = AttestationJSONParser.validateRequest(attestationJSON: jsonString)
 
 if isValid {
     // Proceed with the request
     print("Attestation passed - proceeding")
 } else {
     // Block the user
     print("Attestation failed - blocking user")
     showSecurityAlert()
 }
 
 
 Example 2: If you already have parsed JSON dictionary
 
 if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
     let flags = AttestationJSONParser.parseAndValidate(jsonDict: json)
     
     if AppAttestationSecurityValidator.shouldBlock(flags) {
         // Block
     }
 }
 
 
 Example 3: Integration with URLSession
 
 func sendAttestationToBackend(attestation: Data, completion: @escaping (Bool) -> Void) {
     let url = URL(string: "https://your-backend.com/verify")!
     var request = URLRequest(url: url)
     request.httpMethod = "POST"
     request.httpBody = attestation
     
     URLSession.shared.dataTask(with: request) { data, response, error in
         guard let data = data,
               let jsonString = String(data: data, encoding: .utf8) else {
             completion(false)
             return
         }
         
         // Parse and validate
         let isValid = AttestationJSONParser.validateRequest(attestationJSON: jsonString)
         completion(isValid)
     }.resume()
 }
 */

// MARK: - Understanding the JSON Structure

/*
 The JSON structure from your backend:
 
 {
   "_children": {
     "fmt": { "_value": "apple-appattest" },
     "attStmt": {
       "_children": {
         "x5c": {
           "_children": [
             {
               "_data": [48, -126, 3, -119, ...]  ← This is the certificate!
             }
           ]
         }
       }
     }
   }
 }
 
 Navigation path:
 root["_children"]["attStmt"]["_children"]["x5c"]["_children"][0]["_data"]
 
 The _data array contains the X.509 certificate in DER format as Int values
 (can be negative because Java/backend uses signed bytes)
 
 We convert these to UInt8 to get the proper certificate bytes.
 */