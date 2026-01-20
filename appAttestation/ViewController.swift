//
//  ViewController.swift
//  appAttestation
//
//  Created by Protectt-108 on 20/01/26.
//

import UIKit
import Foundation
import Security
import CryptoKit

class ViewController: UIViewController {
    @IBAction func oidddddd(_ sender: Any) {
        DispatchQueue.main.asyncAfter(deadline: .now() + 2){
            if SecurityFlags.hasDeviceModelField{
                print("========flag found")
            }else {
                print("=========flag didnt founddddddd")
            }
        }
    }
    
    override func viewDidLoad() {
        super.viewDidLoad()
        // Do any additional setup after loading the view.
        
        
        exampleUsage()
  
    }
    func validateAttestation(jsonString: String) -> (isValid: Bool, flags: SecurityFlags) {
        let flags = AttestationJSONParser.parseAndValidate(jsonString: jsonString)
        let isValid = !AppAttestationSecurityValidator.shouldBlock(flags)
        return (isValid, flags)
    }

    // MARK: - 📋 EXAMPLE USAGE

    func exampleUsage() {
        
        // Device 1: LEGITIMATE DEVICE (from your first log)
        let device1JSON = """
        ADD YOUR CBOR OBJECT HERE   
        """
        
        print("\n" + String(repeating: "=", count: 70))
        print("🔍 Testing Device 1 (Expected: LOW RISK - Development)")
        print(String(repeating: "=", count: 70))
        
        let (isValid1, flags1) = validateAttestation(jsonString: device1JSON)
        printResults(isValid: isValid1, flags: flags1)
    }

    func printResults(isValid: Bool, flags: SecurityFlags) {
        print("📊 Results:")
        print("   Risk Level: \(flags.riskLevel.rawValue)")
        print("   Jailbroken: \(flags.isJailbroken ? "⚠️ YES" : "✅ NO")")
        print("   Debug Mode: \(flags.isDebugMode ? "⚠️ YES" : "✅ NO")")
        print("   Distribution: \(SecurityFlags.DistributionType(rawValue: flags.distributionType)?.description ?? "Unknown")")
        print("   Custom Provisioning: \(flags.customProvisioning ?? "None")")
        print("   iOS Version: \(flags.iosVersion ?? "N/A")")
        print("   Device Model: \(flags.deviceModel ?? "N/A")")
        print("   Reason: \(flags.riskReason)")
        print("\n   VERDICT: \(isValid ? "✅ ALLOW" : "🚫 BLOCK")")
        print(String(repeating: "=", count: 70))
    }


}

