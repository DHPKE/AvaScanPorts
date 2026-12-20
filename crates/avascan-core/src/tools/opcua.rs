//! OPC UA server and client, without security and with anonymous sessions.
//!
//! The server offers a few variables under Objects/AvaScan that clients can read,
//! subscribe to and write. Commands typed in the send bar:
//! - server: `read [name]`, `write <name> <value>`
//! - client: `browse [node]`, `read <node>`, `write <node> <value>`, `subscribe <node>`
//!
//! The client also answers the interface's node tree with [`Request`]s.

use super::{lock, Ctx, Runner, ToolConfig};
use opcua::client::{ClientBuilder, DataChangeCallback, IdentityToken, Session};
use opcua::crypto::SecurityPolicy;
use opcua::server::address_space::{AccessLevel, Variable};
use opcua::server::diagnostics::NamespaceMetadata;
use opcua::server::node_manager::memory::{simple_node_manager, SimpleNodeManager};
use opcua::server::ServerBuilder;
use opcua::types::{
    AttributeId, BrowseDescription, BrowseDirection, BrowseResultMask, DataValue,
    MessageSecurityMode, MonitoredItemCreateRequest, NodeClass, NodeId, QualifiedName, ReadValueId,
    ReferenceDescription, ReferenceTypeId, StatusCode, TimestampsToReturn, UAString,
    UserTokenPolicy, Variant, VariantTypeId, WriteValue,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::runtime::Runtime;

type Values = Arc<Mutex<BTreeMap<&'static str, Variant>>>;

const NAMESPACE: &str = "urn:avascan";
const TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_USAGE: &str =
    "Use: browse [node], read <node>, write <node> <value> or subscribe <node>";
const SERVER_USAGE: &str = "Use: read [name] or write <name> <value>";
/// Most children of one node the client lists.
const MAX_CHILDREN: usize = 1000;

/// The server's variables: name, starting value and whether clients may write it.
fn variables() -> [(&'static str, Variant, bool); 5] {
    [
        ("Counter", Variant::Int32(0), false),
        ("Switch", Variant::Boolean(false), true),
        ("Level", Variant::Double(0.0), true),
        ("Number", Variant::Int32(0), true),
        ("Text", Variant::from("Hello from AvaScan"), true),
    ]
}

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let runtime = runtime()?;
    let _context = runtime.enter(); // the server spawns tasks while it is built
    let listener = runtime.block_on(tokio::net::TcpListener::bind(("0.0.0.0", config.port)))?;
    let host = dns_lookup::get_hostname().unwrap_or_else(|_| "localhost".into());
    let (server, handle) = ServerBuilder::new_anonymous("AvaScan")
        .application_uri("urn:avascan:server")
        .product_uri(NAMESPACE)
        .host(host)
        .port(config.port)
        .pki_dir(pki_dir())
        .diagnostics_enabled(true)
        .with_node_manager(simple_node_manager(
            NamespaceMetadata {
                namespace_uri: NAMESPACE.into(),
                ..Default::default()
            },
            "avascan",
        ))
        .build()
        .map_err(io::Error::other)?;
    let manager = handle
        .node_managers()
        .get_of_type::<SimpleNodeManager>()
        .ok_or_else(|| io::Error::other("OPC UA node manager missing"))?;
    let ns = handle
        .get_namespace_index(NAMESPACE)
        .ok_or_else(|| io::Error::other("OPC UA namespace missing"))?;

    // The variables' values live here rather than in the address space, so that the
    // write callbacks (which run while the address space is locked) can change them.
    let values: Values = Arc::new(Mutex::new(
        variables().into_iter().map(|(n, v, _)| (n, v)).collect(),
    ));
    let (writes, written) = mpsc::channel();
    {
        let mut space = manager.address_space().write();
        let folder = NodeId::new(ns, "AvaScan");
        space.add_folder(
            &folder,
            QualifiedName::new(ns, "AvaScan"),
            "AvaScan",
            &NodeId::objects_folder_id(),
        );
        for (name, value, writable) in variables() {
            let id = NodeId::new(ns, name);
            let mut variable = Variable::new(&id, QualifiedName::new(ns, name), name, value);
            let shared = values.clone();
            manager
                .inner()
                .add_read_callback(id.clone(), move |_, _, _| {
                    Ok(DataValue::new_now(lock(&shared)[name].clone()))
                });
            if writable {
                let access = AccessLevel::CURRENT_READ | AccessLevel::CURRENT_WRITE;
                variable.set_access_level(access);
                variable.set_user_access_level(access);
                let (shared, writes) = (values.clone(), writes.clone());
                manager
                    .inner()
                    .add_write_callback(id, move |value, _| match value.value {
                        Some(value) => {
                            let _ = writes.send(format!("Wrote {name} = {value}"));
                            lock(&shared).insert(name, value);
                            StatusCode::Good
                        }
                        None => StatusCode::BadNothingToDo,
                    });
            }
            let _ = space.add_variables(vec![variable], &folder);
        }
    }

    Ok(Box::new(move |ctx| {
        let task = runtime.spawn(server.run_with(listener));
        let mut sessions = 0;
        let mut tick = Instant::now();
        while ctx.running() && !task.is_finished() {
            while let Ok(text) = written.try_recv() {
                ctx.decoded(&"client", text);
            }
            while let Some(message) = ctx.next_message() {
                match server_command(&mut lock(&values), &String::from_utf8_lossy(&message.data)) {
                    Ok(text) => ctx.info(text),
                    Err(e) => ctx.error(e),
                }
            }
            if tick.elapsed() >= Duration::from_secs(1) {
                tick = Instant::now();
                if let Some(Variant::Int32(n)) = lock(&values).get_mut("Counter") {
                    *n = n.wrapping_add(1);
                }
            }
            let now = session_count(&handle);
            if now != sessions {
                ctx.info(format!(
                    "{now} client session{} open",
                    if now == 1 { "" } else { "s" }
                ));
                sessions = now;
            }
            ctx.idle();
        }
        handle.cancel();
        match runtime.block_on(async { tokio::time::timeout(TIMEOUT, task).await }) {
            Ok(Ok(Err(e))) => ctx.error(e),
            Ok(Err(e)) => ctx.error(e.to_string()),
            _ => {}
        }
    }))
}

/// Runs a command on the server's own variables; returns what to log.
fn server_command(
    values: &mut BTreeMap<&'static str, Variant>,
    text: &str,
) -> Result<String, String> {
    let (verb, rest) = split_word(text);
    let (name, value) = split_word(rest);
    let names = || values.keys().copied().collect::<Vec<_>>().join(", ");
    let found = values
        .keys()
        .copied()
        .find(|n| n.eq_ignore_ascii_case(name));
    match (verb.to_ascii_lowercase().as_str(), found) {
        ("read", _) if name.is_empty() => Ok(values
            .iter()
            .map(|(n, v)| format!("{n} = {v}"))
            .collect::<Vec<_>>()
            .join(" · ")),
        ("read", Some(name)) => Ok(format!("{name} = {}", values[name])),
        ("write", Some(name)) => {
            let value = parse_like(&values[name], value)?;
            let text = format!("Set {name} = {value}");
            values.insert(name, value);
            Ok(text)
        }
        ("read" | "write", None) => Err(format!("No variable {name}; there are {}", names())),
        _ => Err(SERVER_USAGE.into()),
    }
}

fn session_count(handle: &opcua::server::ServerHandle) -> u32 {
    use opcua::types::VariableId::Server_ServerDiagnostics_ServerDiagnosticsSummary_CurrentSessionCount as SESSIONS;
    match handle
        .info()
        .diagnostics
        .get(SESSIONS)
        .and_then(|v| v.value)
    {
        Some(Variant::UInt32(n)) => n,
        _ => 0,
    }
}

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let runtime = runtime()?;
    let url = if config.host.starts_with("opc.tcp://") {
        config.host.clone()
    } else {
        format!("opc.tcp://{}:{}/", config.host, config.port)
    };
    let mut client = ClientBuilder::new()
        .application_name("AvaScan")
        .application_uri("urn:avascan:client")
        .product_uri(NAMESPACE)
        .pki_dir(pki_dir())
        .trust_server_certs(true)
        .session_retry_limit(0)
        .client()
        .map_err(|e| io::Error::other(e.join("; ")))?;
    let endpoint = (
        url.as_str(),
        SecurityPolicy::None.to_str(),
        MessageSecurityMode::None,
        UserTokenPolicy::anonymous(),
    );
    let (session, event_loop) = runtime
        .block_on(timed(
            client.connect_to_matching_endpoint(endpoint, IdentityToken::Anonymous),
        ))?
        .map_err(|e| io::Error::other(e.to_string()))?;
    let event_loop = runtime.spawn(event_loop.run());
    if !runtime.block_on(timed(session.wait_for_connection()))? {
        return Err(io::Error::other("The server refused the session"));
    }

    Ok(Box::new(move |ctx| {
        ctx.info(format!("Connected to {url}"));
        let (changes, changed) = mpsc::channel();
        let mut subscription = None;
        while ctx.running() && !event_loop.is_finished() {
            while let Some(message) = ctx.next_message() {
                if let Some(reply) = message.reply {
                    let _ = reply.send(answer(&ctx, &url, &runtime, &session, &message.data));
                    continue;
                }
                let text = String::from_utf8_lossy(&message.data).trim().to_string();
                ctx.sent_text(&url, text.clone());
                let run = client_command(&session, &text, &mut subscription, &changes);
                match runtime.block_on(timed(run)) {
                    Ok(Ok(lines)) => lines.into_iter().for_each(|line| ctx.decoded(&url, line)),
                    Ok(Err(e)) => ctx.error_at(&url, e),
                    Err(e) => ctx.error_at(&url, e.to_string()),
                }
            }
            while let Ok(line) = changed.try_recv() {
                ctx.decoded(&url, line);
            }
            ctx.idle();
        }
        if event_loop.is_finished() {
            ctx.error_at(&url, "Connection lost");
        } else {
            let _ = runtime.block_on(timed(session.disconnect()));
        }
    }))
}

/// Answers a request from the node tree, logging writes and failures.
fn answer(
    ctx: &Ctx,
    url: &str,
    runtime: &Runtime,
    session: &Session,
    data: &[u8],
) -> Result<Value, String> {
    let request: Request = serde_json::from_slice(data).map_err(|e| e.to_string())?;
    let written = match &request {
        Request::Write { node, value } => {
            ctx.sent_text(&url, format!("write {node} {value}"));
            Some(node)
        }
        _ => None,
    };
    let answer = runtime
        .block_on(timed(request.answer(session)))
        .unwrap_or_else(|e| Err(e.to_string()));
    match (&answer, written) {
        (Ok(value), Some(node)) => {
            let value = value["value"].as_str().unwrap_or_default();
            ctx.decoded(&url, format!("Wrote {node} = {value}"));
        }
        (Err(e), _) => ctx.error_at(&url, e),
        _ => {}
    }
    answer
}

/// Runs a client command; returns the lines to log.
async fn client_command(
    session: &Arc<Session>,
    text: &str,
    subscription: &mut Option<u32>,
    changes: &mpsc::Sender<String>,
) -> Result<Vec<String>, String> {
    let (verb, rest) = split_word(text);
    let (node, value) = split_word(rest);
    let node = match node {
        "" if verb.eq_ignore_ascii_case("browse") => NodeId::objects_folder_id(),
        "" => return Err(CLIENT_USAGE.into()),
        node => parse_node(node)?,
    };
    let failed = |e: opcua::types::Error| e.to_string();
    match verb.to_ascii_lowercase().as_str() {
        "browse" => {
            let references = browse(session, &node).await?;
            if references.is_empty() {
                return Ok(vec![format!("{node} has no children")]);
            }
            Ok(references
                .into_iter()
                .map(|r| {
                    format!(
                        "{} · {} · {:?}",
                        r.node_id.node_id, r.display_name, r.node_class
                    )
                })
                .collect())
        }
        "read" => Ok(vec![format!("{node} = {}", read(session, &node).await?)]),
        "write" => {
            let value = write(session, &node, value).await?;
            Ok(vec![format!("Wrote {node} = {value}")])
        }
        "subscribe" => {
            let id = match *subscription {
                Some(id) => id,
                None => {
                    let changes = changes.clone();
                    let callback = DataChangeCallback::new(move |value, item| {
                        let value = value.value.map_or("no value".into(), |v| v.to_string());
                        let _ =
                            changes.send(format!("{} = {value}", item.item_to_monitor().node_id));
                    });
                    let id = session
                        .create_subscription(
                            Duration::from_millis(500),
                            60,
                            10,
                            0,
                            0,
                            true,
                            callback,
                        )
                        .await
                        .map_err(failed)?;
                    *subscription = Some(id);
                    id
                }
            };
            let request: MonitoredItemCreateRequest = node.clone().into();
            let created = session
                .create_monitored_items(id, TimestampsToReturn::Neither, vec![request])
                .await
                .map_err(failed)?;
            match created.first().map(|c| c.result.status_code) {
                Some(s) if s.is_good() => Ok(vec![format!("Subscribed to {node}")]),
                Some(s) => Err(format!("Subscription refused: {s}")),
                None => Err("No answer to the subscription".into()),
            }
        }
        _ => Err(CLIENT_USAGE.into()),
    }
}

/// A question from the interface's node tree.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
enum Request {
    /// The children of a node; the Objects folder when `node` is empty.
    Browse { node: String },
    /// The current values of variables.
    Read { nodes: Vec<String> },
    /// Sets a variable, with the value typed as its current one.
    Write { node: String, value: String },
}

/// A node in the tree.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct TreeNode {
    id: String,
    name: String,
    class: String,
    #[serde(flatten)]
    value: Option<NodeValue>,
}

/// A variable's value, as text the interface can edit.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct NodeValue {
    id: String,
    value: String,
    /// The value's type, such as Int16 or String[] for an array.
    data_type: String,
    /// The user may write it and the client can parse it from text.
    writable: bool,
}

impl Request {
    async fn answer(&self, session: &Session) -> Result<Value, String> {
        let answer = match self {
            Self::Browse { node } => {
                let node = match node.as_str() {
                    "" => NodeId::objects_folder_id(),
                    node => parse_node(node)?,
                };
                serde_json::to_value(children(session, &node).await?)
            }
            Self::Read { nodes } => {
                let nodes = nodes
                    .iter()
                    .map(|n| parse_node(n))
                    .collect::<Result<Vec<_>, _>>()?;
                serde_json::to_value(values(session, &nodes).await?)
            }
            Self::Write { node, value } => {
                let node = parse_node(node)?;
                write(session, &node, value).await?;
                let value = values(session, std::slice::from_ref(&node)).await?;
                serde_json::to_value(value.into_iter().next())
            }
        };
        answer.map_err(|e| e.to_string())
    }
}

/// The children of a node, with the values of those that are variables.
async fn children(session: &Session, node: &NodeId) -> Result<Vec<TreeNode>, String> {
    let references = browse(session, node).await?;
    let variables: Vec<NodeId> = references
        .iter()
        .filter(|r| r.node_class == NodeClass::Variable)
        .map(|r| r.node_id.node_id.clone())
        .collect();
    let mut values = values(session, &variables).await?.into_iter();
    Ok(references
        .into_iter()
        .map(|r| TreeNode {
            id: r.node_id.node_id.to_string(),
            name: r.display_name.to_string(),
            class: format!("{:?}", r.node_class),
            value: (r.node_class == NodeClass::Variable)
                .then(|| values.next())
                .flatten(),
        })
        .collect())
}

/// Every hierarchical child reference of a node, up to [`MAX_CHILDREN`].
async fn browse(session: &Session, node: &NodeId) -> Result<Vec<ReferenceDescription>, String> {
    let failed = |e: opcua::types::Error| e.to_string();
    let description = BrowseDescription {
        node_id: node.clone(),
        browse_direction: BrowseDirection::Forward,
        reference_type_id: ReferenceTypeId::HierarchicalReferences.into(),
        include_subtypes: true,
        node_class_mask: 0,
        result_mask: BrowseResultMask::All as u32,
    };
    let mut results = session
        .browse(&[description], 0, None)
        .await
        .map_err(failed)?;
    let mut references = Vec::new();
    loop {
        let result = results.pop().ok_or("No answer to the browse")?;
        if result.status_code.is_bad() {
            return Err(format!("Browse failed: {}", result.status_code));
        }
        references.extend(result.references.unwrap_or_default());
        if result.continuation_point.is_null() {
            return Ok(references);
        }
        // Past the limit, the server is told to forget the rest.
        let enough = references.len() >= MAX_CHILDREN;
        results = session
            .browse_next(enough, &[result.continuation_point])
            .await
            .map_err(failed)?;
        if enough {
            references.truncate(MAX_CHILDREN);
            return Ok(references);
        }
    }
}

/// The values of variables, and whether this user may write them.
async fn values(session: &Session, nodes: &[NodeId]) -> Result<Vec<NodeValue>, String> {
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let reads: Vec<ReadValueId> = nodes
        .iter()
        .flat_map(|node| {
            [AttributeId::Value, AttributeId::UserAccessLevel].map(|attribute| ReadValueId {
                node_id: node.clone(),
                attribute_id: attribute as u32,
                index_range: Default::default(),
                data_encoding: Default::default(),
            })
        })
        .collect();
    let results = session
        .read(&reads, TimestampsToReturn::Neither, 0.0)
        .await
        .map_err(|e| e.to_string())?;
    let write_bit = AccessLevel::CURRENT_WRITE.bits();
    Ok(nodes
        .iter()
        .zip(results.chunks(2))
        .map(|(node, read)| {
            let (value, access) = (&read[0], read.get(1).and_then(|r| r.value.as_ref()));
            let may_write = matches!(access, Some(Variant::Byte(level)) if level & write_bit != 0);
            match &value.value {
                Some(variant) => NodeValue {
                    id: node.to_string(),
                    value: variant.to_string(),
                    data_type: type_name(variant),
                    writable: may_write && editable(variant),
                },
                None => NodeValue {
                    id: node.to_string(),
                    value: value.status.map_or(String::new(), |s| s.to_string()),
                    data_type: String::new(),
                    writable: false,
                },
            }
        })
        .collect())
}

/// Writes `text` to a variable as a value of its current type; returns the value.
async fn write(session: &Session, node: &NodeId, text: &str) -> Result<Variant, String> {
    let value = parse_like(&read(session, node).await?, text)?;
    let write = WriteValue {
        node_id: node.clone(),
        attribute_id: AttributeId::Value as u32,
        index_range: Default::default(),
        value: DataValue::value_only(value.clone()),
    };
    let status = session.write(&[write]).await.map_err(|e| e.to_string())?;
    match status.first() {
        Some(s) if s.is_good() => Ok(value),
        Some(s) => Err(format!("Write refused: {s}")),
        None => Err("No answer to the write".into()),
    }
}

async fn read(session: &Session, node: &NodeId) -> Result<Variant, String> {
    let values = session
        .read(&[node.clone().into()], TimestampsToReturn::Neither, 0.0)
        .await
        .map_err(|e| e.to_string())?;
    let value = values.into_iter().next().unwrap_or_default();
    match (value.value, value.status) {
        (Some(v), _) => Ok(v),
        (None, Some(status)) => Err(format!("Read failed: {status}")),
        (None, None) => Ok(Variant::Empty),
    }
}

fn parse_node(text: &str) -> Result<NodeId, String> {
    NodeId::from_str(text).map_err(|_| format!("Not a node id: {text} (e.g. ns=2;s=Level or i=85)"))
}

/// A value's type name: Int32, or Int32[] for an array.
fn type_name(value: &Variant) -> String {
    match value.type_id() {
        VariantTypeId::Empty => String::new(),
        VariantTypeId::Scalar(t) => format!("{t:?}"),
        VariantTypeId::Array(t, _) => format!("{t:?}[]"),
    }
}

/// Whether [`parse_like`] can turn text into a value of this one's type.
fn editable(value: &Variant) -> bool {
    use Variant as V;
    matches!(
        value,
        V::Boolean(_)
            | V::SByte(_)
            | V::Byte(_)
            | V::Int16(_)
            | V::UInt16(_)
            | V::Int32(_)
            | V::UInt32(_)
            | V::Int64(_)
            | V::UInt64(_)
            | V::Float(_)
            | V::Double(_)
            | V::String(_)
            | V::Empty
    )
}

/// Parses `text` as a value of the same type as `current`.
fn parse_like(current: &Variant, text: &str) -> Result<Variant, String> {
    fn number<T: FromStr>(text: &str) -> Result<T, String> {
        text.parse()
            .map_err(|_| format!("Not a valid number: {text}"))
    }
    Ok(match current {
        Variant::Boolean(_) => Variant::Boolean(match text.to_ascii_lowercase().as_str() {
            "1" | "on" | "true" => true,
            "0" | "off" | "false" => false,
            _ => return Err(format!("Not true or false: {text}")),
        }),
        Variant::SByte(_) => Variant::SByte(number(text)?),
        Variant::Byte(_) => Variant::Byte(number(text)?),
        Variant::Int16(_) => Variant::Int16(number(text)?),
        Variant::UInt16(_) => Variant::UInt16(number(text)?),
        Variant::Int32(_) => Variant::Int32(number(text)?),
        Variant::UInt32(_) => Variant::UInt32(number(text)?),
        Variant::Int64(_) => Variant::Int64(number(text)?),
        Variant::UInt64(_) => Variant::UInt64(number(text)?),
        Variant::Float(_) => Variant::Float(number(text)?),
        Variant::Double(_) => Variant::Double(number(text)?),
        Variant::String(_) | Variant::Empty => Variant::String(UAString::from(text)),
        other => return Err(format!("Cannot write a {:?} value", other.type_id())),
    })
}

/// Splits off the first word.
fn split_word(text: &str) -> (&str, &str) {
    let text = text.trim();
    text.split_once(char::is_whitespace)
        .map_or((text, ""), |(word, rest)| (word, rest.trim()))
}

fn runtime() -> io::Result<Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
}

/// Where the certificate and its private key go, created for this user alone.
fn pki_dir() -> PathBuf {
    let dir = private_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("avascan-opcua");
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    let _ = builder.create(&dir); // The library reports a folder it cannot use.
    dir
}

/// A folder only this user can write to. Linux shares its temporary folder
/// between all users, so the per-user runtime or cache folder is used there;
/// elsewhere the temporary folder already is per-user.
fn private_dir() -> Option<PathBuf> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    ["XDG_RUNTIME_DIR", "XDG_CACHE_HOME"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .chain(std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
        .find(|dir| dir.is_absolute())
}

async fn timed<T>(future: impl Future<Output = T>) -> io::Result<T> {
    tokio::time::timeout(TIMEOUT, future)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "The OPC UA server did not answer"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{Kind, Outgoing, Tools};

    #[test]
    fn parses_values_like_the_current_one() {
        assert_eq!(
            parse_like(&Variant::Double(0.0), "2.5").unwrap(),
            Variant::Double(2.5)
        );
        assert_eq!(
            parse_like(&Variant::Boolean(false), "on").unwrap(),
            Variant::Boolean(true)
        );
        assert!(parse_like(&Variant::Int32(0), "x").is_err());
    }

    #[test]
    fn server_commands_change_the_variables() {
        let mut values: BTreeMap<_, _> = variables().into_iter().map(|(n, v, _)| (n, v)).collect();
        assert_eq!(
            server_command(&mut values, "write level 0.5").unwrap(),
            "Set Level = 0.5"
        );
        assert_eq!(
            server_command(&mut values, "read Level").unwrap(),
            "Level = 0.5"
        );
        assert!(server_command(&mut values, "write nothing 1").is_err());
    }

    #[test]
    fn client_talks_to_server() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let tools = Tools::default();
        let config = |kind| ToolConfig {
            kind,
            port,
            host: "127.0.0.1".into(),
            folder: String::new(),
        };
        // Started from async code, the way Tauri runs the start command.
        let caller = Runtime::new().unwrap();
        caller.block_on(async {
            tools.start(config(Kind::OpcuaServer)).unwrap();
            tools.start(config(Kind::OpcuaClient)).unwrap();
        });
        for command in [
            "browse",
            "write ns=2;s=Level 1.5",
            "read ns=2;s=Level",
            "subscribe ns=2;s=Text",
        ] {
            let message = Outgoing {
                target: String::new(),
                address: String::new(),
                data: command.into(),
                hex: false,
            };
            tools.send(Kind::OpcuaClient, message).unwrap();
        }
        std::thread::sleep(Duration::from_secs(2));

        let request = |request| tools.request(Kind::OpcuaClient, request).unwrap();
        let objects = request(serde_json::json!({ "op": "browse", "node": "" }));
        assert!(objects
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["id"] == "ns=2;s=AvaScan"));
        let variables = request(serde_json::json!({ "op": "browse", "node": "ns=2;s=AvaScan" }));
        let variable = |name: &str| {
            variables
                .as_array()
                .unwrap()
                .iter()
                .find(|n| n["name"] == name)
                .unwrap()
                .clone()
        };
        assert_eq!(variable("Level")["dataType"], "Double");
        assert_eq!(variable("Level")["writable"], true);
        assert_eq!(variable("Counter")["writable"], false);
        let written =
            request(serde_json::json!({ "op": "write", "node": "ns=2;s=Number", "value": "-7" }));
        assert_eq!(written["value"], "-7");
        let read = request(serde_json::json!({ "op": "read", "nodes": ["ns=2;s=Number"] }));
        assert_eq!(read[0]["value"], "-7");

        let texts: Vec<String> = tools.log_since(0).into_iter().map(|e| e.text).collect();
        for expected in [
            "ns=2;s=AvaScan · AvaScan · Object",
            "Wrote Level = 1.5",
            "ns=2;s=Level = 1.5",
            "ns=2;s=Text = Hello from AvaScan",
            "Wrote ns=2;s=Number = -7",
        ] {
            assert!(
                texts.iter().any(|t| t == expected),
                "{expected} missing from {texts:#?}"
            );
        }
        tools.stop(Kind::OpcuaClient);
        tools.stop(Kind::OpcuaServer);
    }
}
