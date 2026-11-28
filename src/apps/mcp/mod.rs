//! Model Context Protocol server: protocol, dispatcher, tools, resources, stdio transport.

pub mod protocol;
pub mod resources;
pub mod server;
pub mod tools;
pub mod transport;

pub use server::McpServer;
pub use transport::serve;
