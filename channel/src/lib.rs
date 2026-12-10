//! Channel is a crossbeam channel wrapper with prometheus metrics
//! expose for each channel :
//! - actual length of channel (can be inc() when sending msg or dec() when receive)
//! - total received messages (inc() when receive)
//!
//! # Example
//! ```
//! use core_channel::CoreChannel;
//! let (sender, receiver) = CoreChannel::new::<String>("test".to_string(), None);
//! ```
//!
//! # Warning
//! care about use CoreReceiver with select! macro
//! select! does not call recv() so metrics will not be updated
//! you should call `your_receiver.update_metrics()` manually

use std::sync::Arc;

use receiver::CoreReceiver;
use sender::CoreSender;

pub mod receiver;
pub mod sender;

#[derive(Clone)]
pub struct CoreChannel {}

impl CoreChannel {
    #[allow(clippy::new_ret_no_self)]
    pub fn new<T>(name: String, capacity: Option<usize>) -> (CoreSender<T>, CoreReceiver<T>) {
        use prometheus::{Counter, Gauge};

        let (s, r) = if let Some(capacity) = capacity {
            crossbeam::channel::bounded::<T>(capacity)
        } else {
            crossbeam::channel::unbounded::<T>()
        };

        // Create gauge for actual length of channel
        // this can be inc() when sending msg or dec() when receive
        let actual_len = Gauge::new(
            format!("{}_channel_actual_size", name),
            "Actual length of channel",
        )
        .expect("Failed to create gauge");

        // Create counter for total received messages
        let received = Counter::new(
            format!("{}_channel_total_receive", name),
            "Total received messages",
        )
        .expect("Failed to create counter");

        // Register metrics in prometheus
        // error here if metrics already registered (ex : ProtocolController>::get_stats )

        #[cfg(not(feature = "test-exports"))]
        {
            use tracing::debug;
            if let Err(e) = prometheus::register(Box::new(actual_len.clone())) {
                debug!("Failed to register actual_len gauge for {} : {}", name, e);
            }

            if let Err(e) = prometheus::register(Box::new(received.clone())) {
                debug!("Failed to register received counter for {} : {}", name, e);
            }
        }

        let sender = CoreSender {
            sender: s,
            name: name.clone(),
            actual_len: actual_len.clone(),
        };

        let receiver = CoreReceiver {
            receiver: r,
            name,
            actual_len,
            received,
            ref_counter: Arc::new(()),
        };

        (sender, receiver)
    }
}
