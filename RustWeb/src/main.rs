use anyhow::{Context, Result};
use reqwest;
use std::env;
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
