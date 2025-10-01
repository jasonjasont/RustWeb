use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose};
use reqwest;
use std::collections::HashMap;
use std::env;
use tokio::process::Command as TokioCommand;
use trust_dns_resolver::config::*;
use trust_dns_resolver::TokioAsyncResolver;

#[tokio::main]
async fn main() -> Result<()> {
    // URL par défaut ou depuis les arguments
    let url = env::args()
        .nth(1)
        .unwrap_or_else(|| "https://taisen.fr".to_string());

    println!("Analyse de {}", url);
    println!("═══════════════════════════════════════════");

    // 1. Réaliser une requête Web GET
    let response = perform_get_request(&url).await?;
    
    // 2. Afficher l'IP et le nom du serveur DNS qui résout le nom de domaine
    resolve_dns(&url).await?;
    
    // 3. Afficher l'IP et le port source/destination de la connexion
    display_source_connection(&url).await?;
    
    // 4. Afficher les headers de sécurité HTTP
    display_security_headers(&response)?;
    
    // 5. Afficher les headers de sécurité HTML
    display_html_security_headers(&url).await?;
    
    // 6. Afficher le Content-Type
    display_content_type(&response)?;
    
    // 7. Extraire et stocker les balises HTML, afficher H1
    extract_and_display_html_tags(&url).await?;
    
    // 8. Afficher les informations du certificat SSL
    display_certificate_info(&url).await?;
    
    // 9. Afficher le traceroute vers le site web
    display_traceroute(&url).await?;

    println!("\nRequete GET reussie !");
    println!("Status: {}", response.status());
    println!("Content-Length: {:?}", response.content_length());

    Ok(())
}

async fn perform_get_request(url: &str) -> Result<reqwest::Response> {
    println!("\nExecution de la requete GET...");
    
    let client = reqwest::Client::new();
    let response = client
        .get(url)
        .send()
        .await
        .context("Erreur lors de l'envoi de la requête GET")?;

    println!("Requete GET effectuee avec succes");
    
    Ok(response)
}

async fn resolve_dns(url: &str) -> Result<()> {
    println!("\nResolution DNS...");
    
    // Extraire le nom de domaine de l'URL
    let domain = extract_domain(url)?;
    
    // Créer un résolveur DNS asynchrone compatible avec Tokio
    let resolver = TokioAsyncResolver::tokio(
        ResolverConfig::default(),
        ResolverOpts::default(),
    );

    // Résoudre le nom de domaine de manière asynchrone
    match resolver.lookup_ip(&domain).await {
        Ok(lookup_result) => {
            println!("Informations DNS pour '{}':", domain);
            
            // Afficher les adresses IP résolues par le serveur DNS
            for ip in lookup_result.iter() {
                println!("   IP resolue par le serveur DNS: {}", ip);
            }
            
            // Afficher le serveur DNS qui a effectué la résolution
            println!("Serveur DNS qui a resolu le domaine:");
            let config = ResolverConfig::default();
            
            // Le premier serveur DNS disponible est généralement celui utilisé
            if let Some(name_server) = config.name_servers().first() {
                let dns_ip = name_server.socket_addr.ip();
                println!("   IP du serveur DNS: {}", dns_ip);
                
                // Identifier le nom du serveur DNS
                let dns_name = match dns_ip.to_string().as_str() {
                    "8.8.8.8" | "8.8.4.4" => "dns.google",
                    "1.1.1.1" | "1.0.0.1" => "cloudflare-dns.com",
                    "9.9.9.9" => "quad9.net",
                    "208.67.222.222" | "208.67.220.220" => "opendns.com",
                    _ => "serveur DNS local/personnalise"
                };
                println!("   Nom du serveur DNS: {}", dns_name);
            }
        }
        Err(e) => {
            println!("Erreur lors de la resolution DNS: {}", e);
        }
    }

    Ok(())
}

fn extract_domain(url: &str) -> Result<String> {
    // Simple extraction du domaine depuis l'URL
    let url_without_protocol = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    
    let domain = url_without_protocol
        .split('/')
        .next()
        .unwrap_or(url_without_protocol)
        .split(':')
        .next()
        .unwrap_or(url_without_protocol);
    
    Ok(domain.to_string())
}

async fn display_source_connection(url: &str) -> Result<()> {
    println!("\nInformations de connexion source...");
    
    // Extraire le domaine et déterminer le port
    let domain = extract_domain(url)?;
    let port = if url.starts_with("https://") { 443 } else { 80 };
    
    // Résoudre l'IP de destination
    let resolver = TokioAsyncResolver::tokio(
        ResolverConfig::default(),
        ResolverOpts::default(),
    );
    
    match resolver.lookup_ip(&domain).await {
        Ok(lookup_result) => {
            if let Some(dest_ip) = lookup_result.iter().next() {
                // Tenter de créer une connexion pour obtenir les informations de socket local et distant
                match std::net::TcpStream::connect(format!("{}:{}", dest_ip, port)) {
                    Ok(stream) => {
                        match stream.local_addr() {
                            Ok(local_addr) => {
                                println!("   IP source: {}", local_addr.ip());
                                println!("   Port source: {}", local_addr.port());
                            }
                            Err(e) => {
                                println!("   Erreur lors de la recuperation de l'adresse locale: {}", e);
                            }
                        }
                        
                        // Afficher aussi l'IP de destination réellement utilisée
                        match stream.peer_addr() {
                            Ok(peer_addr) => {
                                println!("   IP de destination utilisee: {}", peer_addr.ip());
                                println!("   Port de destination: {}", peer_addr.port());
                            }
                            Err(e) => {
                                println!("   Erreur lors de la recuperation de l'adresse distante: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        println!("   Erreur lors de la connexion: {}", e);
                    }
                }
            }
        }
        Err(e) => {
            println!("Erreur lors de la resolution DNS pour la connexion: {}", e);
        }
    }
    
    Ok(())
}

fn display_security_headers(response: &reqwest::Response) -> Result<()> {
    println!("\nHeaders de securite...");
    
    let headers = response.headers();
    let mut found_security_headers = false;
    
    // Liste des headers de sécurité 
    let security_headers = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "x-xss-protection",
        "referrer-policy",
        "permissions-policy",
        "expect-ct",
        "public-key-pins",
        "content-security-policy-report-only",
        "x-permitted-cross-domain-policies",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "access-control-allow-headers",
    ];
    
    for security_header in &security_headers {
        if let Some(value) = headers.get(*security_header) {
            found_security_headers = true;
            match value.to_str() {
                Ok(value_str) => {
                    println!("   {}: {}", security_header.to_uppercase(), value_str);
                }
                Err(_) => {
                    println!("   {}: [valeur non-UTF8]", security_header.to_uppercase());
                }
            }
        }
    }
    
    if !found_security_headers {
        println!("   Aucun header de securite detecte");
    }
    
    Ok(())
}

async fn display_html_security_headers(url: &str) -> Result<()> {
    println!("\nHeaders de securite HTML...");
    
    // Faire une nouvelle requête pour récupérer le contenu HTML
    let client = reqwest::Client::new();
    let response = client
        .get(url)
        .send()
        .await
        .context("Erreur lors de la requête pour l'analyse HTML")?;
    
    let html_content = response.text().await
        .context("Erreur lors de la lecture du contenu HTML")?;
    
    let mut found_html_security = false;
    
    // Rechercher les balises meta de sécurité
    if let Some(csp_meta) = extract_meta_content(&html_content, "content-security-policy") {
        found_html_security = true;
        println!("   META Content-Security-Policy: {}", csp_meta);
    }
    
    if let Some(referrer_meta) = extract_meta_content(&html_content, "referrer") {
        found_html_security = true;
        println!("   META Referrer Policy: {}", referrer_meta);
    }
    
    if let Some(viewport_meta) = extract_meta_content(&html_content, "viewport") {
        if viewport_meta.contains("user-scalable=no") {
            found_html_security = true;
            println!("   META Viewport (securite): {}", viewport_meta);
        }
    }
    
    // Rechercher les balises X-Frame-Options dans les iframes
    if html_content.contains("sandbox=") {
        found_html_security = true;
        println!("   IFRAME Sandbox detecte (securite)");
    }
    
    // Rechercher les attributs de sécurité dans les liens
    if html_content.contains("rel=\"noopener\"") {
        found_html_security = true;
        println!("   LINK rel=\"noopener\" detecte (securite)");
    }
    
    if html_content.contains("rel=\"noreferrer\"") {
        found_html_security = true;
        println!("   LINK rel=\"noreferrer\" detecte (securite)");
    }
    
    // Rechercher les attributs crossorigin
    if html_content.contains("crossorigin=") {
        found_html_security = true;
        println!("   Attribut crossorigin detecte (securite CORS)");
    }
    
    // Rechercher les attributs integrity pour SRI (Subresource Integrity)
    if html_content.contains("integrity=") {
        found_html_security = true;
        println!("   Attribut integrity detecte (SRI - Subresource Integrity)");
    }
    
    if !found_html_security {
        println!("   Aucun header de securite HTML detecte");
    }
    
    Ok(())
}

fn extract_meta_content(html: &str, name: &str) -> Option<String> {
    // Recherche simple des balises meta avec http-equiv ou name
    let patterns = [
        format!("http-equiv=\"{}\"", name),
        format!("http-equiv='{}'", name),
        format!("name=\"{}\"", name),
        format!("name='{}'", name),
    ];
    
    for pattern in &patterns {
        if let Some(start) = html.to_lowercase().find(&pattern.to_lowercase()) {
            // Trouver le début de la balise meta
            if let Some(meta_start) = html[..start].rfind("<meta") {
                // Trouver la fin de la balise meta
                if let Some(meta_end) = html[meta_start..].find('>') {
                    let meta_tag = &html[meta_start..meta_start + meta_end + 1];
                    
                    // Extraire le contenu
                    if let Some(content_start) = meta_tag.to_lowercase().find("content=") {
                        let content_part = &meta_tag[content_start + 8..];
                        let quote_char = if content_part.starts_with('"') { '"' } else { '\'' };
                        if let Some(content_end) = content_part[1..].find(quote_char) {
                            return Some(content_part[1..content_end + 1].to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

fn display_content_type(response: &reqwest::Response) -> Result<()> {
    println!("\nContent-Type...");
    
    let headers = response.headers();
    
    if let Some(content_type) = headers.get("content-type") {
        match content_type.to_str() {
            Ok(content_type_str) => {
                println!("   Content-Type: {}", content_type_str);
                
                // Analyser et expliquer le Content-Type
                analyze_content_type(content_type_str);
            }
            Err(_) => {
                println!("   Content-Type: [valeur non-UTF8]");
            }
        }
    } else {
        println!("   Content-Type: Non specifie");
    }
    
    Ok(())
}

fn analyze_content_type(content_type: &str) {
    println!("   Analyse du Content-Type:");
    
    let main_type = content_type.split(';').next().unwrap_or(content_type).trim();
    
    match main_type {
        "text/html" => {
            println!("      Type: Document HTML");
            println!("      Utilite: Page web avec contenu HTML structure");
        }
        "text/plain" => {
            println!("      Type: Texte brut");
            println!("      Utilite: Contenu textuel sans formatage");
        }
        "application/json" => {
            println!("      Type: Donnees JSON");
            println!("      Utilite: Echange de donnees structurees");
        }
        "application/xml" | "text/xml" => {
            println!("      Type: Document XML");
            println!("      Utilite: Donnees structurees au format XML");
        }
        "application/javascript" | "text/javascript" => {
            println!("      Type: Code JavaScript");
            println!("      Utilite: Script executable cote client");
        }
        "text/css" => {
            println!("      Type: Feuille de style CSS");
            println!("      Utilite: Mise en forme et presentation");
        }
        "image/jpeg" | "image/jpg" => {
            println!("      Type: Image JPEG");
            println!("      Utilite: Image compresse avec perte");
        }
        "image/png" => {
            println!("      Type: Image PNG");
            println!("      Utilite: Image compresse sans perte");
        }
        "image/gif" => {
            println!("      Type: Image GIF");
            println!("      Utilite: Image animee ou statique");
        }
        "image/svg+xml" => {
            println!("      Type: Image SVG");
            println!("      Utilite: Image vectorielle scalable");
        }
        "application/pdf" => {
            println!("      Type: Document PDF");
            println!("      Utilite: Document portable multi-plateforme");
        }
        "application/octet-stream" => {
            println!("      Type: Binaire generique");
            println!("      Utilite: Fichier binaire de type inconnu");
        }
        _ => {
            if main_type.starts_with("text/") {
                println!("      Type: Contenu textuel");
                println!("      Utilite: Donnees lisibles en format texte");
            } else if main_type.starts_with("image/") {
                println!("      Type: Contenu image");
                println!("      Utilite: Donnees visuelles");
            } else if main_type.starts_with("application/") {
                println!("      Type: Application generique");
                println!("      Utilite: Donnees specifiques a une application");
            } else {
                println!("      Type: Type MIME personnalise ou non reconnu");
                println!("      Utilite: Format specifique non standard");
            }
        }
    }
    
    // Analyser l'encodage
    if content_type.contains("charset=") {
        if let Some(charset_part) = content_type.split("charset=").nth(1) {
            let charset = charset_part.split(';').next().unwrap_or(charset_part).trim();
            println!("      Encodage: {}", charset);
            
            match charset.to_lowercase().as_str() {
                "utf-8" => println!("               Support universel des caracteres"),
                "iso-8859-1" | "latin1" => println!("               Encodage Europe occidentale"),
                "ascii" => println!("               Caracteres ASCII basiques uniquement"),
                _ => println!("               Encodage specifique"),
            }
        }
    }
}

async fn extract_and_display_html_tags(url: &str) -> Result<()> {
    println!("\nExtraction des balises HTML...");
    
    // Faire une nouvelle requête pour récupérer le contenu HTML
    let client = reqwest::Client::new();
    let response = client
        .get(url)
        .send()
        .await
        .context("Erreur lors de la requête pour l'extraction HTML")?;
    
    let html_content = response.text().await
        .context("Erreur lors de la lecture du contenu HTML")?;
    
    // Stocker les balises dans un HashMap
    let mut html_tags: HashMap<String, Vec<String>> = HashMap::new();
    
    // Extraire toutes les balises HTML
    extract_html_tags(&html_content, &mut html_tags);
    
    // Afficher le nombre total de balises trouvées
    let total_tags: usize = html_tags.values().map(|v| v.len()).sum();
    println!("   Total de balises trouvees: {}", total_tags);
    
    // Afficher quelques statistiques
    println!("   Types de balises uniques: {}", html_tags.len());
    
    // Rechercher et afficher spécifiquement la balise H1
    display_h1_tags(&html_tags);
    
    Ok(())
}

fn extract_html_tags(html: &str, tags_map: &mut HashMap<String, Vec<String>>) {
    // Utiliser une expression régulière simple pour extraire les balises
    let mut current_pos = 0;
    
    while let Some(start) = html[current_pos..].find('<') {
        let absolute_start = current_pos + start;
        
        if let Some(end) = html[absolute_start..].find('>') {
            let absolute_end = absolute_start + end;
            let tag_content = &html[absolute_start..=absolute_end];
            
            // Extraire le nom de la balise
            if let Some(tag_name) = extract_tag_name(tag_content) {
                // Ignorer les balises de fermeture, commentaires, et doctype
                if !tag_name.starts_with('/') && !tag_name.starts_with('!') && !tag_name.starts_with('?') {
                    let clean_tag_name = tag_name.split_whitespace().next().unwrap_or(&tag_name).to_lowercase();
                    
                    // Pour certaines balises, essayer d'extraire le contenu
                    let content = if matches!(clean_tag_name.as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "title" | "p") {
                        extract_tag_content_safe(html, &clean_tag_name, absolute_end + 1)
                    } else {
                        tag_content.to_string()
                    };
                    
                    tags_map.entry(clean_tag_name)
                        .or_insert_with(Vec::new)
                        .push(content);
                }
            }
            current_pos = absolute_end + 1;
        } else {
            current_pos = absolute_start + 1;
        }
    }
}

fn extract_tag_content_safe(html: &str, tag_name: &str, content_start: usize) -> String {
    let closing_tag = format!("</{}>", tag_name);
    
    // Rechercher la balise fermante à partir de content_start
    if content_start < html.len() {
        if let Some(content_end_rel) = html[content_start..].find(&closing_tag) {
            let content = &html[content_start..content_start + content_end_rel];
            return content.trim().to_string();
        }
    }
    
    // Si on ne trouve pas la balise fermante, retourner une chaîne vide
    String::new()
}

fn extract_tag_name(tag_content: &str) -> Option<String> {
    if tag_content.len() < 3 { // Au minimum <a>
        return None;
    }
    
    let inner = &tag_content[1..tag_content.len()-1]; // Enlever < et >
    Some(inner.split_whitespace().next()?.to_string())
}

fn display_h1_tags(tags_map: &HashMap<String, Vec<String>>) {
    println!("\nBalises H1 trouvees:");
    
    if let Some(h1_tags) = tags_map.get("h1") {
        if h1_tags.is_empty() {
            println!("   Aucune balise H1 trouvee");
        } else {
            println!("   Nombre de balises H1: {}", h1_tags.len());
            for (index, h1_content) in h1_tags.iter().enumerate() {
                // Nettoyer le contenu (enlever les balises internes si présentes)
                let clean_content = strip_html_tags(h1_content);
                if !clean_content.trim().is_empty() {
                    println!("   H1 #{}: \"{}\"", index + 1, clean_content.trim());
                } else {
                    println!("   H1 #{}: [contenu vide ou non textuel]", index + 1);
                }
            }
        }
    } else {
        println!("   Aucune balise H1 trouvee");
    }
}

fn strip_html_tags(input: &str) -> String {
    let mut result = String::new();
    let mut inside_tag = false;
    
    for ch in input.chars() {
        match ch {
            '<' => inside_tag = true,
            '>' => inside_tag = false,
            _ if !inside_tag => result.push(ch),
            _ => {}
        }
    }
    
    result
}

async fn display_certificate_info(url: &str) -> Result<()> {
    println!("\nInformations du certificat SSL...");
    
    // Extraire le domaine de l'URL
    let domain = extract_domain(url)?;
    let port = if url.starts_with("https://") { 443 } else { 80 };
    
    // Pour HTTPS uniquement
    if !url.starts_with("https://") {
        println!("   Analyse du certificat non disponible (connexion non-HTTPS)");
        return Ok(());
    }
    
    // Utiliser reqwest pour obtenir les informations de certificat
    // Note: Cette approche est simplifiée car l'accès direct au certificat
    // avec reqwest est limité. Dans un cas réel, on utiliserait openssl ou rustls
    match std::net::TcpStream::connect(format!("{}:{}", domain, port)) {
        Ok(stream) => {
            // Créer une connexion TLS
            let connector = native_tls::TlsConnector::new()
                .context("Erreur lors de la création du connecteur TLS")?;
            
            match connector.connect(&domain, stream) {
                Ok(tls_stream) => {
                    // Obtenir les informations du certificat
                    if let Some(peer_certificate) = tls_stream.peer_certificate()
                        .context("Erreur lors de la récupération du certificat")? {
                        
                        // Afficher les informations du certificat
                        display_certificate_details(&peer_certificate)?;
                    } else {
                        println!("   Aucun certificat disponible");
                    }
                }
                Err(e) => {
                    println!("   Erreur lors de la connexion TLS: {}", e);
                }
            }
        }
        Err(e) => {
            println!("   Erreur lors de la connexion TCP: {}", e);
        }
    }
    
    Ok(())
}

fn display_certificate_details(cert: &native_tls::Certificate) -> Result<()> {
    // Obtenir le DER du certificat
    let der = cert.to_der().context("Erreur lors de la conversion en DER")?;
    
    // Afficher des informations basiques
    println!("   Taille du certificat: {} octets", der.len());
    
    // Encoder en base64 pour l'affichage (première partie)
    let encoded = general_purpose::STANDARD.encode(&der);
    let preview = if encoded.len() > 64 {
        format!("{}...", &encoded[..64])
    } else {
        encoded
    };
    println!("   Certificat (Base64, apercu): {}", preview);
    
    // Analyse basique du DER pour extraire des informations
    // Note: Ceci est une implémentation simplifiée
    // Dans un vrai projet, on utiliserait une bibliothèque comme x509-parser
    
    println!("   Clé publique:");
    println!("      Format: X.509 DER");
    println!("      Taille: {} octets", der.len());
    
    // Recherche de patterns dans le DER pour identifier le type de clé
    if let Some(key_info) = analyze_der_for_key_type(&der) {
        println!("      Type de clé: {}", key_info);
    } else {
        println!("      Type de clé: Non déterminé");
    }
    
    println!("   Autorité de certification:");
    // Recherche de l'émetteur dans le DER
    if let Some(issuer_info) = extract_issuer_from_der(&der) {
        println!("      Émetteur: {}", issuer_info);
    } else {
        println!("      Émetteur: Non déterminé (analyse DER limitée)");
        println!("      Note: Utiliser OpenSSL ou une bibliothèque x509 complète");
        println!("            pour une analyse détaillée du certificat");
    }
    
    Ok(())
}

fn analyze_der_for_key_type(der: &[u8]) -> Option<String> {
    // Recherche de signatures RSA, ECDSA dans le DER
    // Ceci est une approche simplifiée
    
    if der.windows(9).any(|window| window == b"rsaEncryption") {
        Some("RSA".to_string())
    } else if der.windows(7).any(|window| window == b"id-ecPublicKey") {
        Some("ECDSA".to_string())
    } else if der.windows(11).any(|window| window == b"id-Ed25519") {
        Some("Ed25519".to_string())
    } else {
        None
    }
}

fn extract_issuer_from_der(der: &[u8]) -> Option<String> {
    // Recherche simple de patterns d'autorités connues dans le DER
    // Note: Ceci est très basique et ne remplace pas un vrai parser X.509
    
    let common_cas = [
        ("Let's Encrypt", "Let's Encrypt Authority"),
        ("DigiCert", "DigiCert Inc"),
        ("GlobalSign", "GlobalSign"),
        ("Comodo", "Comodo CA"),
        ("GeoTrust", "GeoTrust Inc"),
        ("VeriSign", "VeriSign"),
        ("Thawte", "Thawte"),
        ("RapidSSL", "RapidSSL"),
        ("GoDaddy", "Go Daddy"),
        ("Cloudflare", "Cloudflare Inc"),
    ];
    
    for (name, full_name) in &common_cas {
        if der.windows(name.len()).any(|window| window == name.as_bytes()) {
            return Some(full_name.to_string());
        }
    }
    
    None
}

async fn display_traceroute(url: &str) -> Result<()> {
    println!("\nTraceroute vers le site web...");
    
    // Extraire le domaine de l'URL
    let domain = extract_domain(url)?;
    
    // Essayer d'abord traceroute, puis tracert (Windows)
    let result = if cfg!(target_os = "windows") {
        // Windows: utiliser tracert
        TokioCommand::new("tracert")
            .arg("-h")
            .arg("15") // Maximum 15 hops
            .arg(&domain)
            .output()
            .await
    } else {
        // Unix/Linux: utiliser traceroute
        TokioCommand::new("traceroute")
            .arg("-m")
            .arg("15") // Maximum 15 hops
            .arg("-n") // Affichage numérique seulement
            .arg(&domain)
            .output()
            .await
    };
    
    match result {
        Ok(output) => {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                parse_and_display_traceroute(&stdout, &domain);
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr);
                println!("   Erreur lors du traceroute: {}", stderr);
                
                // Fallback: essayer une approche alternative
                fallback_traceroute(&domain).await?;
            }
        }
        Err(_) => {
            println!("   Commande traceroute non disponible, utilisation d'une approche alternative...");
            fallback_traceroute(&domain).await?;
        }
    }
    
    Ok(())
}

fn parse_and_display_traceroute(output: &str, domain: &str) {
    println!("   Route vers {}:", domain);
    
    let mut hop_count = 0;
    let mut found_ips = Vec::new();
    
    for line in output.lines() {
        let line = line.trim();
        
        // Ignorer les lignes vides et les en-têtes
        if line.is_empty() || line.starts_with("traceroute") || line.starts_with("Tracing") {
            continue;
        }
        
        // Extraire les IPs de chaque ligne
        if let Some(ip) = extract_ip_from_traceroute_line(line) {
            hop_count += 1;
            found_ips.push(ip.clone());
            println!("      Hop {}: {}", hop_count, ip);
            
            // Limiter à 15 hops pour éviter les boucles
            if hop_count >= 15 {
                break;
            }
        }
    }
    
    if found_ips.is_empty() {
        println!("      Aucune IP d'equipement reseau detectee");
    } else {
        println!("   Total d'equipements traverses: {}", found_ips.len());
    }
}

fn extract_ip_from_traceroute_line(line: &str) -> Option<String> {
    // Recherche d'adresses IP dans la ligne
    // Format typique: " 1  192.168.1.1  1.234 ms  1.456 ms  1.789 ms"
    // ou: " 1  * * *" pour timeout
    
    if line.contains("* * *") {
        return None;
    }
    
    // Chercher une adresse IP dans la ligne
    for word in line.split_whitespace() {
        if is_valid_ip(word) {
            return Some(word.to_string());
        }
    }
    
    None
}

fn is_valid_ip(s: &str) -> bool {
    // Vérification simple d'une adresse IPv4
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    
    for part in parts {
        if part.parse::<u8>().is_err() {
            return false;
        }
    }
    
    true
}

async fn fallback_traceroute(domain: &str) -> Result<()> {
    println!("   Approche alternative: analyse des hops reseau...");
    
    // Approche simple: résoudre l'IP et montrer quelques étapes connues
    let resolver = TokioAsyncResolver::tokio(
        ResolverConfig::default(),
        ResolverOpts::default(),
    );
    
    match resolver.lookup_ip(domain).await {
        Ok(lookup_result) => {
            if let Some(target_ip) = lookup_result.iter().next() {
                println!("      Destination finale: {}", target_ip);
                
                // Simuler quelques hops typiques (cette approche est limitée)
                println!("      Note: Traceroute complet non disponible");
                println!("      Pour un traceroute complet, installer:");
                if cfg!(target_os = "windows") {
                    println!("         - tracert (inclus dans Windows)");
                } else {
                    println!("         - traceroute (sudo apt install traceroute)");
                }
            }
        }
        Err(e) => {
            println!("      Erreur lors de la resolution pour traceroute: {}", e);
        }
    }
    
    Ok(())
}
