// ============================================================
//                        IMPORTS
// ============================================================
use serde::{Deserialize, Serialize};
use tokio_rusqlite::Connection;
use rusqlite::{params, OptionalExtension};
use reqwest::Client;
use blake3;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::sync::Arc;
use tokio::sync::Mutex;
use std::collections::HashMap;

use pqcrypto_sphincsplus::sphincssha2128fsimple::{
    PublicKey, SecretKey, DetachedSignature
};
use pqcrypto_traits::sign::{PublicKey as PublicKeyTrait, SecretKey as SecretKeyTrait};
use pqcrypto_traits::sign::DetachedSignature as DetachedSignatureTrait;

// Web server imports
use axum::{
    extract::{State, Query},
    http::StatusCode,
    response::Html,
    routing::get,
    Router,
};

// ============================================================
//                   DATA STRUCTURES
// ============================================================

#[derive(Serialize, Deserialize, Debug, Clone)]
struct INTXO {
    txid: String,
    vout: u32,
    extrasize: String,
    extra: String,
    sequence: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct RawTransaction {
    inputcount: String,
    inputs: Vec<INTXO>,
    outputcount: String,
    outputs: Vec<(String, u64)>,
    fee: u64,
    sigpub: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
struct Block {
    height: u64,
    hash: String,
    prev_hash: String,
    timestamp: u64,
    nonce: String,
    transactions: String,
    miner: String,
    difficulty: u64,
    block_reward: u64,
    state_root: String,
    receipts_root: String,
    logs_bloom: String,
    extra_data: String,
    version: u32,
    signature: String,
}

// Struct for web display
#[derive(Serialize, Debug)]
struct WebBlock {
    height: u64,
    hash: String,
    miner: String,
    block_reward: f64,
    timestamp: u64,
}

// Struct for block detail
#[derive(Serialize, Debug)]
struct BlockDetail {
    height: u64,
    hash: String,
    prev_hash: String,
    timestamp: u64,
    miner: String,
    nonce: String,
    block_reward: f64,
    difficulty: u64,
    transactions: u32,
    version: u32,
    receipts_root: String,
    signature: String,
}

// Struct for address transactions
#[derive(Serialize, Debug)]
struct AddressTransaction {
    hash: String,
    block: u64,
    ts: u64,
    sender: String,
    receiver: String,
    amount: f64,
}

// Struct for address info
#[derive(Serialize, Debug)]
struct AddressInfo {
    address: String,
    balance: f64,
    transactions: Vec<AddressTransaction>,
}

// Struct for transaction detail
#[derive(Serialize, Debug)]
struct TransactionDetail {
    hash: String,
    block: u64,
    timestamp: u64,
    from_address: String,
    fee: f64,
    data: String,
    amount: f64,
    outputs: Vec<TransactionOutput>,
}

// Struct for transaction output
#[derive(Serialize, Debug)]
struct TransactionOutput {
    address: String,
    amount: f64,
}

// App state
type AppState = Arc<Mutex<Connection>>;

// ============================================================
//                    CONSTANTS
// ============================================================

const DB_PATH: &str = "xparasite.sqlite";
const RPC_URL: &str = "http://localhost:22668/rpc";

// ============================================================
//                          MAIN
// ============================================================

#[tokio::main]
async fn main() {
    // Open SQLite database using asynchronous wrapper
    let conn = Connection::open(DB_PATH)
        .await
        .expect("Failed to open SQLite DB");

    // Enable WAL mode for concurrency
    conn.call(|conn| {
        conn.pragma_update(None, "journal_mode", &"WAL")?;
        conn.pragma_update(None, "synchronous", &"NORMAL")?;
        Ok(())
    })
    .await
    .expect("Failed to enable WAL mode");

    println!("[DB] SQLite opened in WAL mode (high concurrency enabled)");

    // Initialize database tables
    initialize_database(&conn).await;

    // Wrap connection in Arc<Mutex> for sharing between tasks
    let db_conn = Arc::new(Mutex::new(conn));

    // Clone for the block processor
    let db_processor = db_conn.clone();

    // Start block processing in background
    tokio::spawn(async move {
        process_blocks_loop(db_processor).await;
    });

    // Start web server
    start_web_server(db_conn).await;
}

// ============================================================
//                 WEB SERVER
// ============================================================

async fn start_web_server(db_conn: AppState) {
    println!("[WEB] Starting web server on http://localhost:8088");

    let app = Router::new()
        .route("/", get(handle_index))
        .route("/block", get(handle_block_detail))
        .route("/address", get(handle_address))
        .route("/tx", get(handle_tx_detail))
        .with_state(db_conn);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8088")
        .await
        .expect("Failed to bind to address");
    
    println!("[WEB] Server running on http://localhost:8088");
    
    axum::serve(listener, app)
        .await
        .expect("Server failed");
}

// ============================================================
//                 HANDLERS
// ============================================================

// Index page handler
async fn handle_index(
    State(db_conn): State<AppState>,
) -> Result<Html<String>, StatusCode> {
    match get_recent_blocks(&db_conn).await {
        Ok(blocks) => {
            let html = generate_index_html(&blocks);
            Ok(Html(html))
        }
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

// Block detail handler
async fn handle_block_detail(
    Query(params): Query<HashMap<String, String>>,
    State(db_conn): State<AppState>,
) -> Result<Html<String>, StatusCode> {
    let hash = params.get("hash").cloned().unwrap_or_default();
    let height_param = params.get("height").and_then(|h| h.parse::<u64>().ok());
    
    match get_block_detail(&db_conn, hash, height_param).await {
        Ok(Some(block)) => {
            let html = generate_block_detail_html(&block);
            Ok(Html(html))
        }
        Ok(None) => Err(StatusCode::NOT_FOUND),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

// Address handler
async fn handle_address(
    Query(params): Query<HashMap<String, String>>,
    State(db_conn): State<AppState>,
) -> Result<Html<String>, StatusCode> {
    let address = params.get("address").cloned().unwrap_or_default();
    let stype = params.get("s").cloned().unwrap_or_default();
    
    println!("[DEBUG] Address request: address={}, stype={}", address, stype);
    
    if address.is_empty() {
        return Ok(Html(generate_address_redirect_html()));
    }
    
    match get_address_info(&db_conn, &address, &stype).await {
        Ok(Some(address_info)) => {
            println!("[DEBUG] Found address info with {} transactions", address_info.transactions.len());
            let html = generate_address_html(&address_info, &stype);
            Ok(Html(html))
        }
        Ok(None) => {
            println!("[DEBUG] No address info found");
            let html = generate_address_html_empty(&address);
            Ok(Html(html))
        }
        Err(e) => {
            println!("[ERROR] get_address_info failed: {}", e);
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

// Transaction detail handler
async fn handle_tx_detail(
    Query(params): Query<HashMap<String, String>>,
    State(db_conn): State<AppState>,
) -> Result<Html<String>, StatusCode> {
    let hash = params.get("hash").cloned().unwrap_or_default();
    
    if hash.is_empty() {
        return Ok(Html(generate_tx_redirect_html()));
    }
    
    match get_tx_detail(&db_conn, &hash).await {
        Ok(Some(tx_detail)) => {
            let html = generate_tx_detail_html(&tx_detail);
            Ok(Html(html))
        }
        Ok(None) => {
            println!("[DEBUG] Transaction not found: {}", hash);
            Err(StatusCode::NOT_FOUND)
        }
        Err(e) => {
            println!("[ERROR] get_tx_detail failed: {}", e);
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

// ============================================================
//                 DATABASE QUERIES
// ============================================================

// Get recent blocks from database
async fn get_recent_blocks(db_conn: &AppState) -> Result<Vec<WebBlock>, Box<dyn std::error::Error>> {
    let conn = db_conn.lock().await;
    let blocks: Vec<WebBlock> = conn.call(|conn| {
        let mut stmt = conn.prepare(
            "SELECT height, hash, miner, block_reward, timestamp 
             FROM xpara_blocks 
             ORDER BY height DESC 
             LIMIT 25"
        )?;
        
        let block_iter = stmt.query_map([], |row| {
            Ok(WebBlock {
                height: row.get(0)?,
                hash: row.get(1)?,
                miner: row.get(2)?,
                block_reward: row.get::<_, u64>(3)? as f64 / 100_000_000.0,
                timestamp: row.get(4)?,
            })
        })?;
        
        let mut blocks = Vec::new();
        for block in block_iter {
            blocks.push(block?);
        }
        Ok(blocks)
    }).await?;
    
    Ok(blocks)
}

// Obtener detalle del bloque
async fn get_block_detail(
    db_conn: &AppState, 
    hash: String,
    height: Option<u64>
) -> Result<Option<BlockDetail>, Box<dyn std::error::Error>> {
    let conn = db_conn.lock().await;
    
    let block: Option<BlockDetail> = conn.call(move |conn| {
        let query = if !hash.is_empty() {
            "SELECT height, hash, prev_hash, timestamp, miner, nonce, block_reward, 
                    difficulty, transactions, version, receipts_root, signature 
             FROM xpara_blocks WHERE hash = ? LIMIT 1"
        } else if let Some(h) = height {
            "SELECT height, hash, prev_hash, timestamp, miner, nonce, block_reward, 
                    difficulty, transactions, version, receipts_root, signature 
             FROM xpara_blocks WHERE height = ? LIMIT 1"
        } else {
            return Ok(None);
        };
        
        let mut stmt = conn.prepare(query)?;
        
        let result = if !hash.is_empty() {
            stmt.query_row([&hash], |row| {
                Ok(BlockDetail {
                    height: row.get(0)?,
                    hash: row.get(1)?,
                    prev_hash: row.get(2)?,
                    timestamp: row.get(3)?,
                    miner: row.get(4)?,
                    nonce: row.get(5)?,
                    block_reward: row.get::<_, u64>(6)? as f64 / 100_000_000.0,
                    difficulty: row.get(7)?,
                    transactions: row.get::<_, u32>(8)?,
                    version: row.get(9)?,
                    receipts_root: row.get(10)?,
                    signature: row.get(11)?,
                })
            })
        } else {
            stmt.query_row([height.unwrap()], |row| {
                Ok(BlockDetail {
                    height: row.get(0)?,
                    hash: row.get(1)?,
                    prev_hash: row.get(2)?,
                    timestamp: row.get(3)?,
                    miner: row.get(4)?,
                    nonce: row.get(5)?,
                    block_reward: row.get::<_, u64>(6)? as f64 / 100_000_000.0,
                    difficulty: row.get(7)?,
                    transactions: row.get::<_, u32>(8)?,
                    version: row.get(9)?,
                    receipts_root: row.get(10)?,
                    signature: row.get(11)?,
                })
            })
        };
        
        match result {
            Ok(block) => Ok(Some(block)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(tokio_rusqlite::Error::Rusqlite(e)),
        }
    }).await?;
    
    Ok(block)
}

async fn get_address_info(
    db_conn: &AppState,
    address: &str,
    stype: &str,
) -> Result<Option<AddressInfo>, Box<dyn std::error::Error>> {
    println!("[DEBUG] get_address_info called: address={}, stype={}", address, stype);
    
    let conn = db_conn.lock().await;
    
    let address_for_balance = address.to_string();
    let address_for_transactions = address.to_string();
    let stype_for_transactions = stype.to_string();
    
    println!("[DEBUG] Querying balance...");
    let balance: f64 = conn.call(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT SUM(amount) as balance FROM xpara_outputs WHERE address = ? AND spent = 0"
        )?;
        
        println!("[DEBUG] Executing balance query for address: {}", address_for_balance);
        
        let balance: u64 = stmt.query_row([&address_for_balance], |row| {
            let result: Option<u64> = row.get(0)?;
            println!("[DEBUG] Balance query result: {:?}", result);
            Ok(result.unwrap_or(0))
        })?;
        
        println!("[DEBUG] Final balance: {}", balance);
        Ok(balance as f64 / 100_000_000.0)
    }).await?;
    
    println!("[DEBUG] Balance retrieved: {}", balance);
    
    println!("[DEBUG] Querying transactions...");
    let transactions: Vec<AddressTransaction> = conn.call(move |conn| {
        let query = if stype_for_transactions == "rewards" {
            println!("[DEBUG] Using rewards query");
            "SELECT t.hash, t.block, t.ts, t.from_address AS sender, o.address AS receiver, o.amount
             FROM xpara_transactions t
             JOIN xpara_outputs o ON o.txid = t.hash
             WHERE o.address = ? AND t.from_address = ''
             ORDER BY t.block DESC
             LIMIT 100"
        } else {
            println!("[DEBUG] Using standard query");

            "SELECT t.hash, t.block, t.ts, t.from_address AS sender, o.address AS receiver, o.amount
             FROM xpara_transactions t
             JOIN xpara_outputs o ON o.txid = t.hash
             WHERE o.address = ? AND t.from_address != ''
             UNION ALL
             SELECT t.hash, t.block, t.ts, t.from_address AS sender, o.address AS receiver, o.amount
             FROM xpara_transactions t
             JOIN xpara_outputs o ON o.txid = t.hash
             WHERE t.from_address = ?
             ORDER BY block DESC
             LIMIT 100"
        };
        
        println!("[DEBUG] Preparing query: {}", query);
        let mut stmt = conn.prepare(query)?;
        
        let tx_iter: Box<dyn Iterator<Item = Result<AddressTransaction, rusqlite::Error>>> = 
            if stype_for_transactions == "rewards" {
                println!("[DEBUG] Executing rewards query");
                Box::new(stmt.query_map([&address_for_transactions], |row| {
                    let tx = AddressTransaction {
                        hash: row.get(0)?,
                        block: row.get(1)?,
                        ts: row.get(2)?,
                        sender: row.get(3)?,
                        receiver: row.get(4)?,
                        amount: row.get::<_, u64>(5)? as f64 / 100_000_000.0,
                    };
                    println!("[DEBUG] Found transaction: {} -> {}", tx.sender, tx.receiver);
                    Ok(tx)
                })?)
            } else {
                println!("[DEBUG] Executing standard query");
                Box::new(stmt.query_map([&address_for_transactions, &address_for_transactions], |row| {
                    let tx = AddressTransaction {
                        hash: row.get(0)?,
                        block: row.get(1)?,
                        ts: row.get(2)?,
                        sender: row.get(3)?,
                        receiver: row.get(4)?,
                        amount: row.get::<_, u64>(5)? as f64 / 100_000_000.0,
                    };
                    println!("[DEBUG] Found transaction: {} -> {}", tx.sender, tx.receiver);
                    Ok(tx)
                })?)
            };
        
        let mut transactions = Vec::new();
        for tx in tx_iter {
            match tx {
                Ok(tx) => transactions.push(tx),
                Err(e) => {
                    println!("[ERROR] Failed to parse transaction row: {}", e);
                    return Err(tokio_rusqlite::Error::Rusqlite(e));
                }
            }
        }
        
        println!("[DEBUG] Total transactions found: {}", transactions.len());
        Ok(transactions)
    }).await?;
    
    println!("[DEBUG] get_address_info completed successfully");
    
    if transactions.is_empty() && balance == 0.0 {
        Ok(None)
    } else {
        Ok(Some(AddressInfo {
            address: address.to_string(),
            balance,
            transactions,
        }))
    }
}

async fn get_tx_detail(
    db_conn: &AppState,
    hash: &str,
) -> Result<Option<TransactionDetail>, Box<dyn std::error::Error>> {
    println!("[DEBUG] get_tx_detail called: hash={}", hash);
    
    let conn = db_conn.lock().await;
    
    let hash_for_tx = hash.to_string();
    let hash_for_outputs = hash.to_string();
    
    let tx_info: Option<(String, u64, u64, String, u64, String)> = conn.call(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT t.hash, t.block, t.ts, t.from_address, t.fee, t.extra, b.timestamp
             FROM xpara_transactions t
             JOIN xpara_blocks b ON t.block = b.height
             WHERE t.hash = ? LIMIT 1"
        )?;
        
        let result = stmt.query_row([&hash_for_tx], |row| {
            Ok((
                row.get(0)?, // hash
                row.get(1)?, // block
                row.get(6)?, // timestamp from block
                row.get(3)?, // from_address
                row.get(4)?, // fee
                row.get(5)?, // extra
            ))
        });
        
        match result {
            Ok(info) => Ok(Some(info)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(tokio_rusqlite::Error::Rusqlite(e)),
        }
    }).await?;
    
    if tx_info.is_none() {
        return Ok(None);
    }
    
    let (tx_hash, block, timestamp, from_address, fee, extra) = tx_info.unwrap();

    let outputs: Vec<TransactionOutput> = conn.call(move |conn| {
        let mut stmt = conn.prepare(
            "SELECT address, amount FROM xpara_outputs WHERE txid = ? ORDER BY vout"
        )?;
        
        let output_iter = stmt.query_map([&hash_for_outputs], |row| {
            Ok(TransactionOutput {
                address: row.get(0)?,
                amount: row.get::<_, u64>(1)? as f64 / 100_000_000.0,
            })
        })?;
        
        let mut outputs = Vec::new();
        for output in output_iter {
            outputs.push(output?);
        }
        Ok(outputs)
    }).await?;

    let total_amount = if outputs.len() > 1 {
        outputs.iter().take(outputs.len() - 1).map(|o| o.amount).sum()
    } else if !outputs.is_empty() {
        outputs[0].amount
    } else {
        0.0
    };
    
    Ok(Some(TransactionDetail {
        hash: tx_hash,
        block,
        timestamp,
        from_address,
        fee: fee as f64 / 100_000_000.0,
        data: extra,
        amount: total_amount,
        outputs,
    }))
}

// ============================================================
//                 HTML GENERATORS
// ============================================================

// Generate HTML for index page (MODIFICADO para incluir link a address)
fn generate_index_html(blocks: &[WebBlock]) -> String {
    let blocks_html: String = blocks.iter()
        .map(|block| {
            format!(
                r#"<tr>
    <td><a href="/block?hash={}">#{}</a></td>
    <td><a href="/block?hash={}">{}...</a></td>
    <td><a href="/address?address={}">{}...</a></td>
    <td>{}</td>
    <td>{}</td>
</tr>"#,
                block.hash,
                block.height,
                block.hash,
                &block.hash[..16],
                block.miner,
                &block.miner[..16],
                format!("{:.2}", block.block_reward),
                time_ago(block.timestamp)
            )
        })
        .collect();

    format!(
        r#"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Block Explorer</title>
  <style>
    body {{
      font-family: Arial, sans-serif;
      margin: 20px;
      background: #0a0a0a;
      color: #e0fdfd;
    }}
    
    h1 {{
      color: #00ffff;
      border-bottom: 2px solid #00e0e0;
      padding-bottom: 10px;
      margin-bottom: 20px;
    }}

    table {{
      width: 100%;
      border-collapse: collapse;
      background: #111;
      box-shadow: 0 0 10px rgba(0,255,255,0.1);
    }}
    
    th, td {{
      border: 1px solid #033;
      padding: 12px;
      text-align: left;
    }}
    
    th {{
      background: #012d2d;
      color: #00e0e0;
      font-weight: bold;
    }}
    
    tr:nth-child(even) {{
      background: #0f1a1a;
    }}
    
    tr:hover {{
      background: #022;
    }}
    
    a {{
      color: #00ffff;
      text-decoration: none;
    }}
    
    a:hover {{
      text-decoration: underline;
    }}
  </style>
</head>
<body>

<h1>Latest Blocks</h1>

<table>
  <thead>
    <tr>
      <th>Height</th>
      <th>Hash</th>
      <th>Miner</th>
      <th>Reward</th>
      <th>Age</th>
    </tr>
  </thead>
  <tbody>
    {}
  </tbody>
</table>

</body>
</html>"#,
        blocks_html
    )
}

// Generate HTML for block detail page
fn generate_block_detail_html(block: &BlockDetail) -> String {
    let fields = vec![
        ("Height", format!("#{}", block.height), false),
        ("Hash", block.hash.clone(), true),
        ("Previous Hash", block.prev_hash.clone(), true),
        ("Age", time_ago(block.timestamp), false),
        ("Miner", format!(r#"<a href="/address?address={}">{}</a>"#, block.miner, block.miner), false),
        ("Nonce", block.nonce.clone(), false),
        ("Reward", format!("{:.2} xPARA", block.block_reward), false),
        ("Difficulty", block.difficulty.to_string(), false),
        ("Transactions", format!("{} txs", format_number_short(block.transactions)), false),
        ("Version", block.version.to_string(), false),
        ("Receipts Root", block.receipts_root.clone(), false),
        ("Signature", block.signature.clone(), false),
    ];

    let fields_html: String = fields.iter()
        .map(|(key, value, is_hash)| {
            let value_html = if *is_hash {
                if key == &"Previous Hash" && !value.is_empty() {
                    format!(r#"<a href="/block?hash={}">{}</a>"#, value, value)
                } else {
                    format!(r#"<a href="/block?hash={}">{}</a>"#, value, value)
                }
            } else {
                value.clone()
            };
            
            format!(
                r#"<tr>
    <th>{}</th>
    <td>{}</td>
</tr>"#,
                key, value_html
            )
        })
        .collect();

    format!(
        r#"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Block #{}</title>
  <style>
    body {{
      font-family: Arial, sans-serif;
      margin: 20px;
      background: #0a0a0a;
      color: #e0fdfd;
    }}
    
    h1 {{
      color: #00ffff;
      border-bottom: 2px solid #00e0e0;
      padding-bottom: 10px;
      margin-bottom: 20px;
      word-break: break-all;
      font-size: 1.2em;
    }}

    .back-button {{
      background: #0066cc;
      color: white;
      border: none;
      padding: 10px 20px;
      border-radius: 5px;
      cursor: pointer;
      font-size: 14px;
      margin-bottom: 20px;
      text-decoration: none;
      display: inline-block;
    }}

    .back-button:hover {{
      background: #0088ff;
    }}

    table {{
      width: 100%;
      border-collapse: collapse;
      background: #111;
      box-shadow: 0 0 10px rgba(0,255,255,0.1);
    }}
    
    th, td {{
      border: 1px solid #033;
      padding: 12px;
      text-align: left;
      word-break: break-all;
    }}
    
    th {{
      background: #012d2d;
      color: #00e0e0;
      font-weight: bold;
      width: 200px;
    }}
    
    tr:nth-child(even) {{
      background: #0f1a1a;
    }}
    
    tr:hover {{
      background: #022;
    }}
    
    a {{
      color: #00ffff;
      text-decoration: none;
    }}
    
    a:hover {{
      text-decoration: underline;
    }}
  </style>
</head>
<body>

<a href="/" class="back-button">← Back to Blocks</a>
<h1>Block #{} - {}</h1>

<table>
  <tbody>
    {}
  </tbody>
</table>

</body>
</html>"#,
        block.height, block.height, &block.hash[..32], fields_html
    )
}

fn format_timestamp(timestamp: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    
    let diff = now - timestamp;
    
    if diff < 3600 {
        format!("{} min ago", diff / 60)
    } else if diff < 86400 {
        format!("{} hours ago", diff / 3600)
    } else {
        format!("{} days ago", diff / 86400)
    }
}

fn generate_address_html(address_info: &AddressInfo, stype: &str) -> String {
    let transactions_html: String = address_info.transactions.iter()
        .filter(|tx| tx.receiver != tx.sender)
        .map(|tx| {
            let sender_display = if tx.sender.is_empty() {
                if tx.amount > 0.7 {
                    "uPOW Pool".to_string()
                } else if tx.amount > 0.1 {
                    "Staking".to_string()
                } else {
                    "Node".to_string()
                }
            } else {
                format!(r#"<a href="/address?address={}">{}...</a>"#, tx.sender, &tx.sender[..16])
            };
            
            format!(
                r#"<tr>
    <td><a href="/tx?hash={}">{}...</a></td> <!-- CAMBIADO: de /block a /tx -->
    <td>{}</td>
    <td>{}</td>
    <td>{}</td>
    <td><a href="/address?address={}">{}...</a></td>
    <td>{:.2} xPARA</td>
</tr>"#,
                tx.hash, &tx.hash[..16],
                tx.block,
                format_timestamp(tx.ts),
                sender_display,
                tx.receiver, &tx.receiver[..16],
                tx.amount
            )
        })
        .collect();
    
    let standard_active = if stype != "rewards" { "active" } else { "" };
    let rewards_active = if stype == "rewards" { "active" } else { "" };
    
    let base_html = format!(
        r#"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>xPARASITE EXPLORER - Address Details</title>
  <style>
    body {{
      background: #0a0a0a;
      color: #e0fdfd;
      font-family: Arial, sans-serif;
      margin: 20px;
    }}
    
    h1, h2, h3 {{
      color: #00ffff;
    }}

    h1 {{
      border-bottom: 2px solid #00e0e0;
      padding-bottom: 10px;
    }}

    .back-button {{
      background: #0066cc;
      color: white;
      border: none;
      padding: 10px 20px;
      border-radius: 5px;
      cursor: pointer;
      font-size: 14px;
      margin-bottom: 20px;
      text-decoration: none;
      display: inline-block;
    }}

    .back-button:hover {{
      background: #0088ff;
    }}

    .tab-button {{
      display: inline-block;
      padding: 8px 16px;
      margin: 4px;
      background: #003333;
      border: 1px solid #00ffff;
      color: #00ffff;
      border-radius: 6px;
      font-weight: bold;
      font-size: 0.9em;
      text-decoration: none;
      transition: 0.2s;
    }}

    .tab-button:hover {{
      background: #005555;
    }}

    .tab-button.active {{
      background: #007777;
    }}

    table {{
      width: 100%;
      border-collapse: collapse;
      background: #111;
      box-shadow: 0 0 10px rgba(0,255,255,0.1);
      margin-top: 20px;
    }}
    
    th, td {{
      border: 1px solid #033;
      padding: 12px;
      text-align: left;
    }}
    
    th {{
      background: #012d2d;
      color: #00e0e0;
      font-weight: bold;
    }}
    
    tr:nth-child(even) {{
      background: #0f1a1a;
    }}
    
    tr:hover {{
      background: #022;
    }}
    
    a {{
      color: #00ffff;
      text-decoration: none;
    }}
    
    a:hover {{
      text-decoration: underline;
    }}

    .address-header {{
      word-break: break-all;
      margin-bottom: 20px;
    }}

    .footer {{
      margin-top: 3em;
      text-align: center;
      font-size: 0.8em;
      color: #055;
    }}
  </style>
</head>
<body>

<a href="/" class="back-button">← Back to Blocks</a>

<div class="address-header">
  <h2>Address: {}</h2>
</div>

<table>
  <tbody>
    <tr>
      <th>Balance</th>
      <td>{:.2} xPARA</td>
    </tr>
  </tbody>
</table>

<h3>Transactions</h3>
<div>
  <a href="/address?address={}" class="tab-button {}">Standard</a>
  <a href="/address?address={}&s=rewards" class="tab-button {}">Rewards</a>
</div>
"#,
        address_info.address,
        address_info.balance,
        address_info.address, standard_active,
        address_info.address, rewards_active
    );
    
    let transactions_table = if !transactions_html.is_empty() {
        format!(
            r#"
<table>
  <thead>
    <tr>
      <th>Hash</th>
      <th>Block</th>
      <th>Timestamp</th>
      <th>From</th>
      <th>To</th>
      <th>Amount</th>
    </tr>
  </thead>
  <tbody>
    {}
  </tbody>
</table>
"#,
            transactions_html
        )
    } else {
        "<p>No transactions found.</p>".to_string()
    };
    
    let footer = r#"
<footer class="footer">
  xPARA Block Explorer
</footer>

</body>
</html>"#;
    
    base_html + &transactions_table + footer
}

fn generate_address_html_empty(address: &str) -> String {
    format!(
        r#"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>xPARASITE EXPLORER - Address Not Found</title>
  <style>
    body {{
      background: #0a0a0a;
      color: #e0fdfd;
      font-family: Arial, sans-serif;
      margin: 20px;
    }}
    
    .back-button {{
      background: #0066cc;
      color: white;
      border: none;
      padding: 10px 20px;
      border-radius: 5px;
      cursor: pointer;
      font-size: 14px;
      margin-bottom: 20px;
      text-decoration: none;
      display: inline-block;
    }}

    .back-button:hover {{
      background: #0088ff;
    }}
  </style>
</head>
<body>

<a href="/" class="back-button">← Back to Blocks</a>

<h2>Address: {}</h2>
<p>No transactions found for this address.</p>

</body>
</html>"#,
        address
    )
}

fn generate_address_redirect_html() -> String {
    r#"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Redirecting...</title>
  <script>
    window.location.href = "/";
  </script>
</head>
<body>
  <p>Redirecting to <a href="/">home page</a>...</p>
</body>
</html>"#.to_string()
}

fn generate_tx_detail_html(tx: &TransactionDetail) -> String {
    let (action_text, amount_text) = if !tx.outputs.is_empty() {
        let first_output = &tx.outputs[0];
        if first_output.address == "xP00000000000000000000000000000000000000000000000000000000000000" {
            ("burned", first_output.amount)
        } else {
            ("sent", tx.amount)
        }
    } else {
        ("sent", tx.amount)
    };
    
    let fields = vec![
        ("Hash", tx.hash.clone(), true),
        ("Block", format!(r#"<a href="/block?height={}">#{}</a>"#, tx.block, tx.block), false),
        ("Age", time_ago(tx.timestamp), false),
        ("From", if tx.from_address.is_empty() {
            "Coinbase".to_string()
        } else {
            format!(r#"<a href="/address?address={}">{}</a>"#, tx.from_address, tx.from_address)
        }, false),
        ("Fee", format!("{:.8} xPARA", tx.fee), false),
        ("Amount", format!("{:.8} xPARA", amount_text), false),
        ("Data", tx.data.clone(), false),
    ];

    let fields_html: String = fields.iter()
        .map(|(key, value, is_hash)| {
            let value_html = if *is_hash {
                format!(r#"<a href="/tx?hash={}">{}</a>"#, value, value)
            } else {
                value.clone()
            };
            
            format!(
                r#"<tr>
    <th>{}</th>
    <td>{}</td>
</tr>"#,
                key, value_html
            )
        })
        .collect();

    let outputs_html: String = tx.outputs.iter()
        .map(|output| {
            let address_display = if output.address == tx.from_address {
                format!("{} (change)", output.address)
            } else {
                format!(r#"<a href="/address?address={}">{}</a>"#, output.address, output.address)
            };
            
            format!(
                r#"<tr>
    <td>{}</td>
    <td>{:.8} xPARA</td>
</tr>"#,
                address_display, output.amount
            )
        })
        .collect();

    format!(
        r#"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>xPARASITE EXPLORER - Transaction Details</title>
  <style>
    body {{
      background: #0a0a0a;
      color: #e0fdfd;
      font-family: Arial, sans-serif;
      margin: 20px;
    }}
    
    h1, h2, h3 {{
      color: #00ffff;
    }}

    h1 {{
      border-bottom: 2px solid #00e0e0;
      padding-bottom: 10px;
      margin-bottom: 20px;
      word-break: break-all;
      font-size: 1.2em;
    }}

    .back-button {{
      background: #0066cc;
      color: white;
      border: none;
      padding: 10px 20px;
      border-radius: 5px;
      cursor: pointer;
      font-size: 14px;
      margin-bottom: 20px;
      text-decoration: none;
      display: inline-block;
    }}

    .back-button:hover {{
      background: #0088ff;
    }}

    table {{
      width: 100%;
      border-collapse: collapse;
      background: #111;
      box-shadow: 0 0 10px rgba(0,255,255,0.1);
      margin-top: 20px;
    }}
    
    th, td {{
      border: 1px solid #033;
      padding: 12px;
      text-align: left;
      word-break: break-all;
    }}
    
    th {{
      background: #012d2d;
      color: #00e0e0;
      font-weight: bold;
      width: 200px;
    }}
    
    tr:nth-child(even) {{
      background: #0f1a1a;
    }}
    
    tr:hover {{
      background: #022;
    }}
    
    a {{
      color: #00ffff;
      text-decoration: none;
    }}
    
    a:hover {{
      text-decoration: underline;
    }}

    .footer {{
      margin-top: 3em;
      text-align: center;
      font-size: 0.8em;
      color: #055;
    }}
  </style>
</head>
<body>

<a href="/" class="back-button">← Back to Blocks</a>

<h1>Transaction: {}</h1>

<table>
  <tbody>
    {}
  </tbody>
</table>

<h3>Outputs</h3>
<table>
  <thead>
    <tr>
      <th>Address</th>
      <th>Amount</th>
    </tr>
  </thead>
  <tbody>
    {}
  </tbody>
</table>

<footer class="footer">
  xPARA Transaction Explorer
</footer>

</body>
</html>"#,
        &tx.hash[..32], fields_html, outputs_html
    )
}


fn generate_tx_redirect_html() -> String {
    r#"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Redirecting...</title>
  <script>
    window.location.href = "/";
  </script>
</head>
<body>
  <p>Redirecting to <a href="/">home page</a>...</p>
</body>
</html>"#.to_string()
}

// ============================================================
//                 HELPER FUNCTIONS
// ============================================================

// Time ago helper function
fn time_ago(timestamp: u64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let diff = now - timestamp;

    if diff < 60 {
        format!("{} sec{} ago", diff, if diff != 1 { "s" } else { "" })
    } else if diff < 3600 {
        format!("{} min ago", diff / 60)
    } else if diff < 86400 {
        format!("{} hour ago", diff / 3600)
    } else {
        format!("{} day ago", diff / 86400)
    }
}

fn format_number_short(num: u32) -> String {
    if num >= 1_000_000_000 {
        format!("{:.1}G", num as f64 / 1_000_000_000.0)
    } else if num >= 1_000_000 {
        format!("{:.1}M", num as f64 / 1_000_000.0)
    } else if num >= 1_000 {
        format!("{:.1}K", num as f64 / 1_000.0)
    } else {
        num.to_string()
    }
}

// ============================================================
//                 BLOCK PROCESSING LOOP
// ============================================================

async fn process_blocks_loop(db_conn: AppState) {
    let client = Client::new();
    let mut block_number = get_last_block_height(&db_conn).await + 1;

    loop {
        if let Some(blocks) = get_blocks(block_number, &client).await {
            if blocks.is_empty() {
                println!("Waiting for new blocks...");
                tokio::time::sleep(Duration::from_secs(60)).await;
                continue;
            }

            for block in blocks {
                println!("Processing block #{} {}", block.height, block.hash);

                if let Err(e) = process_block(&db_conn, &block).await {
                    eprintln!("Error processing block: {}", e);
                    continue;
                }

                block_number += 1;
            }
        } else {
            println!("RPC returned empty or failed. Retrying...");
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }
}

// ============================================================
//                 INITIALIZE DATABASE
// ============================================================
async fn initialize_database(conn: &Connection) {
    conn.call(|conn| {
        // Create blocks table
        conn.execute(
            r"CREATE TABLE IF NOT EXISTS xpara_blocks (
                height INTEGER PRIMARY KEY,
                hash TEXT UNIQUE NOT NULL,
                prev_hash TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                miner TEXT NOT NULL,
                nonce TEXT NOT NULL,
                version INTEGER NOT NULL,
                block_reward INTEGER NOT NULL,
                difficulty INTEGER NOT NULL,
                transactions INTEGER NOT NULL,
                state_root TEXT NOT NULL,
                receipts_root TEXT NOT NULL,
                logs_bloom TEXT NOT NULL,
                signature TEXT NOT NULL,
                extra_data TEXT NOT NULL
            )",
            [],
        )?;

        // Create transactions table
        conn.execute(
            r"CREATE TABLE IF NOT EXISTS xpara_transactions (
                hash TEXT PRIMARY KEY,
                rawtx TEXT NOT NULL,
                block INTEGER NOT NULL,
                ts INTEGER NOT NULL,
                fee INTEGER NOT NULL,
                from_address TEXT NOT NULL,
                status TEXT NOT NULL,
                extra TEXT DEFAULT '',
                FOREIGN KEY (block) REFERENCES xpara_blocks(height)
            )",
            [],
        )?;

        // Create outputs table
        conn.execute(
            r"CREATE TABLE IF NOT EXISTS xpara_outputs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                txid TEXT NOT NULL,
                vout INTEGER NOT NULL,
                address TEXT NOT NULL,
                amount INTEGER NOT NULL,
                spent INTEGER DEFAULT 0,
                extra TEXT DEFAULT '',
                FOREIGN KEY (txid) REFERENCES xpara_transactions(hash),
                UNIQUE(txid, vout)
            )",
            [],
        )?;

        // Create indexes for better performance
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_blocks_height ON xpara_blocks(height)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_blocks_hash ON xpara_blocks(hash)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_txs_block ON xpara_transactions(block)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_txs_from ON xpara_transactions(from_address)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_outputs_address ON xpara_outputs(address)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_outputs_spent ON xpara_outputs(spent)",
            [],
        )?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_outputs_txid_vout ON xpara_outputs(txid, vout)",
            [],
        )?;

        println!("[DB] Database tables initialized successfully");
        Ok(())
    })
    .await
    .expect("Failed to initialize database tables");
}

// ============================================================
//            GET LAST BLOCK FROM SQLITE
// ============================================================
async fn get_last_block_height(db_conn: &AppState) -> u64 {
    let conn = db_conn.lock().await;
    conn.call(|conn| {
        let result: Option<u64> =
            conn.query_row("SELECT MAX(height) FROM xpara_blocks", [], |row| row.get(0))
                .optional()
                .unwrap_or(None);

        Ok(result.unwrap_or(0))
    })
    .await
    .unwrap()
}

// ============================================================
//                  FETCH BLOCKS FROM RPC
// ============================================================
async fn get_blocks(height: u64, client: &Client) -> Option<Vec<Block>> {
    let payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": height,
        "method": "xp_getBlocks",
        "params": [height.to_string()]
    });

    let res = client.post(RPC_URL).json(&payload).send().await.ok()?;
    let json: serde_json::Value = res.json().await.ok()?;
    serde_json::from_value(json["result"].clone()).ok()
}

// ============================================================
//                     PROCESS BLOCK
// ============================================================
async fn process_block(db_conn: &AppState, block: &Block) -> Result<(), Box<dyn std::error::Error>> {
    let conn = db_conn.lock().await;

    // Clone block fields into owned variables
    let height = block.height;
    let hash = block.hash.clone();
    let prev_hash = block.prev_hash.clone();
    let timestamp = block.timestamp;
    let miner = block.miner.clone();
    let nonce = block.nonce.clone();
    let version = block.version;
    let block_reward = block.block_reward;
    let difficulty = block.difficulty;
    let tx_count = count_tx(&block.transactions);
    let state_root = block.state_root.clone();
    let receipts_root = block.receipts_root.clone();
    let logs_bloom = block.logs_bloom.clone();
    let signature = block.signature.clone();
    let extra_data = block.extra_data.clone();

    // Then move these into the closure
    conn.call(move |conn| {
        conn.execute(
            r"INSERT OR REPLACE INTO xpara_blocks (
                height, hash, prev_hash, timestamp, miner, nonce, version,
                block_reward, difficulty, transactions, state_root,
                receipts_root, logs_bloom, signature, extra_data
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                height, hash, prev_hash, timestamp, miner, nonce, version,
                block_reward, difficulty, tx_count, state_root,
                receipts_root, logs_bloom, signature, extra_data
            ],
        )?;
        Ok(())
    }).await?;

    // Split raw tx hex list
    let txs = block.transactions.trim().split('-');

    for rawtx_hex in txs {
        let rawtx_hex = rawtx_hex.trim();
        if rawtx_hex.is_empty() {
            continue;
        }

        println!("Processing raw tx: {}", rawtx_hex);

        // async closure to allow await inside processing
        let result = (|| async {
            // Decode TX bytes
            let rawtx_bytes = match hex::decode(rawtx_hex) {
                Ok(b) => b,
                Err(e) => {
                    println!("Hex decode error: {}", e);
                    return Ok(());
                }
            };

            // Deserialize bincode
            let tx: RawTransaction = match bincode::deserialize(&rawtx_bytes) {
                Ok(t) => t,
                Err(e) => {
                    println!("Bincode decode error: {}", e);
                    return Ok(());
                }
            };

            // Compute TX hash
            let blake_hash = blake3::hash(rawtx_hex.as_bytes());
            let tx_hash = hex::encode(blake_hash.as_bytes());

            // Compute from address
            let mut from_address_hash = String::new();
            if !tx.sigpub.is_empty() {
                let pk_bytes = hex::decode(&tx.sigpub)?;
                let pk = PublicKey::from_bytes(&pk_bytes)?;
                let addr_hash = blake3::hash(pk.as_bytes());
                from_address_hash = hex::encode(addr_hash.as_bytes());
                from_address_hash.replace_range(0..2, "xP");
            }

            // Insert transaction
            conn.call({
                let rawtx_hex = hex::encode(&rawtx_bytes);
                let tx_hash = tx_hash.clone();
                let from_address_hash = from_address_hash.clone();
                let height = block.height;
                let ts = block.timestamp;
                let fee = tx.fee;

                move |conn| {
                    conn.execute(
                        "INSERT INTO xpara_transactions
                            (hash, rawtx, block, ts, fee, from_address, status)
                         VALUES (?, ?, ?, ?, ?, ?, 'confirmed')",
                        params![tx_hash, rawtx_hex, height, ts, fee, from_address_hash],
                    )?;
                    Ok(())
                }
            })
            .await?;

            // Mark inputs as spent
            for input in &tx.inputs {
                let extra = input.extra.clone();
                let txid = input.txid.clone();
                let vout = input.vout;
                let tx_hash_clone = tx_hash.clone();

                conn.call(move |conn| {
                    conn.execute(
                        "UPDATE xpara_outputs SET spent = 1, extra = ? WHERE txid = ? AND vout = ?",
                        params![extra, txid, vout],
                    )?;

                    conn.execute(
                        "UPDATE xpara_transactions SET extra = ? WHERE hash = ?",
                        params![extra, tx_hash_clone],
                    )?;

                    Ok(())
                })
                .await?;
            }

            // Insert outputs
            for (index, (address, amount)) in tx.outputs.iter().enumerate() {
                let address = address.clone();
                let amount = *amount;
                let index = index as u32;
                let tx_hash_clone = tx_hash.clone();

                conn.call(move |conn| {
                    conn.execute(
                        "INSERT INTO xpara_outputs (txid, vout, address, amount, spent)
                         VALUES (?, ?, ?, ?, 0)",
                        params![tx_hash_clone, index, address, amount],
                    )?;
                    Ok(())
                })
                .await?;
            }

            Ok::<(), Box<dyn std::error::Error>>(())
        })().await;

        if let Err(e) = result {
            println!("❌ Transaction error: {}", e);
            continue;
        }
    }

    Ok(())
}

// ============================================================
//                     COUNT TXS
// ============================================================
fn count_tx(s: &str) -> u32 {
    s.split('-').filter(|x| !x.trim().is_empty()).count() as u32
}