pub mod auth;
pub mod authzen;
pub mod cedar;
pub mod config;
pub mod error;
pub mod grpc;
pub mod http;
pub mod models;
pub mod store;

/// Encoded protobuf `FileDescriptorSet` covering all RRM and `AuthZEN` gRPC services,
/// served via unauthenticated gRPC Server Reflection (`v1` and `v1alpha`).
pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("rrm_descriptor");

/// Generated protobuf/gRPC types for the RRM management & authorization API.
#[allow(unused_qualifications, clippy::all, clippy::pedantic)]
pub mod pb {
    tonic::include_proto!("rrm.v1");
}

/// Generated protobuf/gRPC types for the `OpenID` `AuthZEN` authorization API.
#[allow(unused_qualifications, clippy::all, clippy::pedantic)]
pub mod authzen_pb {
    tonic::include_proto!("authzen.authorization.v1");
}
