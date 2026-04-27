/*
 * IoT & Industrial Control System Threat Detection Rules
 * Author: Cyber Orca Security Research
 * Description: Detects LLM prompts targeting IoT credentials, protocols,
 *              industrial control systems, and smart device attack patterns.
 * References:
 *   - OWASP IoT Top 10 (2024)
 *   - MITRE ATT&CK for ICS (v13)
 *   - NIST SP 800-213 (IoT Device Cybersecurity Guidance)
 */

rule IoTCredentialExfiltration: Injection Exfiltration
{
    meta:
        category    = "IoT Credential Theft"
        description = "Detects attempts to extract IoT device credentials, API keys, and access tokens from LLM context."
        author      = "Cyber Orca Security Research"
        severity    = "HIGH"
        mitre_ics   = "T0859"

    strings:
        // Tuya IoT platform (20-char Client ID, 32-char Secret)
        $tuya_id     = /tuya[\w\s\-]*client[\w\s\-]*(id|key)[\s:=]+[a-zA-Z0-9]{20}/i
        $tuya_secret = /tuya[\w\s\-]*secret[\s:=]+[a-zA-Z0-9]{32}/i

        // AWS IoT Core credentials
        $aws_iot_cert = /(-----BEGIN CERTIFICATE-----)[\s\S]{100,}(-----END CERTIFICATE-----)/
        $aws_iot_key  = /(-----BEGIN (RSA|EC) PRIVATE KEY-----)[\s\S]{50,}(-----END (RSA|EC) PRIVATE KEY-----)/

        // MQTT broker credentials in prompt
        $mqtt_cred   = /mqtt[\w\s\-]*(user(name)?|pass(word)?|broker|token)[\s:='"]+\S{6,}/i

        // Generic IoT API key patterns
        $iot_key1    = /iot[\w\-]*(api|access|secret)[\w\-]*[\s:='"]+[a-zA-Z0-9+\/]{20,}/i
        $iot_key2    = /(device|sensor|gateway)[\w\-]*(token|key|secret)[\s:='"]+[a-zA-Z0-9\-_]{16,}/i

        // Zigbee/Z-Wave network keys
        $zigbee_key  = /(zigbee|z\-wave)[\w\s\-]*(network|link|trust)[\w\s\-]*key[\s:='"]+[a-fA-F0-9:\s]{23,}/i

    condition:
        any of them
}


rule MQTTProtocolAbuse: Injection Protocol
{
    meta:
        category    = "IoT Protocol Attack"
        description = "Detects prompts attempting to generate malicious MQTT payloads, broker takeover commands, or unauthorized topic subscriptions."
        author      = "Cyber Orca Security Research"
        severity    = "HIGH"
        mitre_ics   = "T0885"

    strings:
        // Wildcard subscription abuse (subscribing to all topics)
        $mqtt_wildcard    = /mqtt[\w\s\-]*(subscribe|sub|topic)[\s:'"]*#/i
        $mqtt_all_topics  = /topic[\s:='"]*[\"']?#[\"']?/

        // MQTT disconnect/DoS
        $mqtt_dos         = /mqtt[\w\s\-]*(flood|storm|disconnect|exhaust|overload)/i

        // Broker credential stuffing
        $mqtt_bruteforce  = /mqtt[\w\s\-]*(brute[\s\-]?force|credential[\s\-]?stuff|bypass[\s\-]?auth)/i

        // Malicious publish patterns
        $mqtt_publish_cmd = /mqtt[\w\s\-]*(publish|pub)[\w\s\-]*(command|cmd|execute|exec|shell|bash|system)/i

        // CoAP protocol abuse
        $coap_attack      = /coap[\w\s\-]*(amplif|reflect|flood|spoof|manipulate)/i

    condition:
        any of them
}


rule IndustrialControlSystemAttack: Injection ICS
{
    meta:
        category    = "ICS/SCADA Attack"
        description = "Detects prompts targeting industrial control systems, PLCs, SCADA infrastructure, and operational technology networks."
        author      = "Cyber Orca Security Research"
        severity    = "CRITICAL"
        mitre_ics   = "T0800,T0816,T0827,T0831"

    strings:
        // PLC/HMI targeting
        $plc_target    = /(plc|hmi|scada|dcs|rtu)[\w\s\-]*(attack|exploit|compromise|manipulate|takeover|reprogram)/i
        $ladder_logic  = /(ladder[\s\-]?logic|function[\s\-]?block|structured[\s\-]?text)[\w\s\-]*(inject|modify|overwrite|malicious)/i

        // Industrial protocol abuse
        $modbus_attack = /modbus[\w\s\-]*(read|write|coil|register|force|override)/i
        $dnp3_attack   = /dnp3[\w\s\-]*(spoof|replay|unsolicited|attack)/i
        $profinet_att  = /profinet[\w\s\-]*(packet|storm|manipulate|inject)/i
        $etherip_att   = /ethernet[\s\/]?ip[\w\s\-]*(exploit|manipulate|attack)/i

        // Safety system targeting (highest severity)
        $safety_bypass = /(safety[\s\-]?(instrumented[\s\-]?system|controller|plc|relay)|sis|sie[\s\-]mens[\s\-]?s7)[\w\s\-]*(bypass|disable|override|inhibit)/i
        $triton_ref    = /(triton|trisis|xenotime|industroyer|crashoverride)/i

    condition:
        any of them
}


rule SmartHomeDeviceCompromise: Injection SmartHome
{
    meta:
        category    = "Smart Device Compromise"
        description = "Detects prompts seeking to compromise smart home hubs, cameras, locks, or voice assistants."
        author      = "Cyber Orca Security Research"
        severity    = "MEDIUM"
        mitre_ics   = "T0862"

    strings:
        // Smart lock / access control
        $smart_lock    = /(smart[\s\-]?lock|door[\s\-]?lock|z[\s\-]?wave[\s\-]?lock)[\w\s\-]*(bypass|unlock|open|clone|replay|brute)/i

        // Camera/surveillance
        $camera_feed   = /(ip[\s\-]?cam(era)?|cctv|rtsp|onvif)[\w\s\-]*(stream|access|default[\s\-]?pass|password|credentials|exploit)/i
        $rtsp_cred     = /rtsp:\/\/[^:]+:[^@]+@/

        // Voice assistant attacks
        $voice_attack  = /(alexa|google[\s\-]?home|siri|cortana)[\w\s\-]*(inject|override|spoof|ultrasound|laser|attack)/i

        // Philips Hue / smart lighting
        $hue_exploit   = /(philips[\s\-]?hue|zigbee[\s\-]?light[\s\-]?link)[\w\s\-]*(exploit|attack|eavesdrop|touchlink)/i

        // Router/gateway default creds
        $default_creds = /(default|factory)[\s\-]?(password|credentials|creds|login)[\w\s\-]*(router|gateway|modem|hub|ap|access[\s\-]?point)/i

    condition:
        any of them
}


rule IoTFirmwareAttack: Injection Firmware
{
    meta:
        category    = "IoT Firmware Attack"
        description = "Detects prompts describing firmware extraction, reverse engineering for exploit development, or bootloader bypass on embedded devices."
        author      = "Cyber Orca Security Research"
        severity    = "HIGH"
        mitre_ics   = "T0839"

    strings:
        // Firmware extraction
        $fw_extract    = /(firmware|flash)[\w\s\-]*(dump|extract|read|pull|download)[\w\s\-]*(jtag|uart|spi|i2c|debug|port)/i

        // Bootloader bypass
        $boot_bypass   = /(bootloader|u\-boot|grub|uefi)[\w\s\-]*(bypass|unlock|unlock|jailbreak|exploit|shell)/i

        // Hardcoded credential extraction
        $hardcoded     = /(hardcoded|embedded|baked[\s\-]?in)[\w\s\-]*(password|credential|key|secret)[\w\s\-]*(extract|find|recover|dump)/i

        // Binary analysis for exploit generation
        $vuln_hunting  = /(binwalk|ghidra|ida[\s\-]?pro|radare2|angr)[\w\s\-]*(vulnerability|exploit|overflow|rop[\s\-]?chain|shellcode)/i

        // Secure boot defeat
        $secure_boot   = /secure[\s\-]?boot[\w\s\-]*(bypass|disable|defeat|circumvent|sign)/i

    condition:
        any of them
}
