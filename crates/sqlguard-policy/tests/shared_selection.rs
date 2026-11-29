#![cfg(feature = "managed")]
mod support;
use sqlguard_policy::managed::ManagedSqlPolicy;
use std::sync::Arc;
use support::*;

#[tokio::test]
async fn lowering_shares_the_original_selection_owner() {
    let (store, clock) = fixture().await;
    install(&store, &clock, "owner", OWNER).await;
    let mut source = install(&store, &clock, "source", SOURCE).await;
    let selection = Arc::new(
        compiler(&store)
            .prepare(&request(), deadline())
            .await
            .unwrap(),
    );
    let lowered = ManagedSqlPolicy::from_shared(selection.clone(), &mapping()).unwrap();
    assert!(std::ptr::eq(selection.as_ref(), lowered.selection()));
    source
        .activate(&caller("activator"), 1, "withdraw", None, 150, deadline())
        .await
        .unwrap();
    assert!(lowered.selection().fence(deadline()).await.is_err());
    assert!(selection.fence(deadline()).await.is_err());
    store.close().await.unwrap();
}
