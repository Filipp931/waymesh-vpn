use waymesh_migration::{Coordinator, Error, Event, Grant, Mode, Node, Uuid};

fn main() -> Result<(), Error> {
    let grant = Grant {
        network_id: Uuid::from_u128(1),
        server: "entry".into(),
        device: Uuid::from_u128(2),
        group: "family".into(),
        access_revision: 10,
    };
    let old = Node([1; 32]);
    let new = Node([2; 32]);
    let mut c = Coordinator::new(1, old, [grant.clone()])?;
    let first = c.open(c.revision(), &grant)?;
    c.plan(c.revision(), new, [grant.clone()])?;
    let ticket = c.publish(c.revision(), &grant)?;
    // Synthetic events. A real adapter must probe the authenticated data path.
    for event in [Event::Downloaded, Event::Applied, Event::PathVerified(new)] {
        c.report(c.revision(), &ticket, event)?;
        let client = c.client(grant.device).unwrap();
        println!(
            "{:?} -> new flows use generation {}",
            client.progress,
            client.serving.unwrap().generation
        );
    }
    let second = c.open(c.revision(), &grant)?;
    assert_eq!((first.target.node, second.target.node), (old, new));
    assert_eq!(c.retire(c.revision(), Mode::Graceful), Err(Error::InUse));
    println!("Waiting for {} old session", c.impact()?.sessions.len());
    c.close(c.revision(), &first)?;
    c.retire(c.revision(), Mode::Graceful)?;
    assert!(c.is_bound(&second));
    println!("Previous identity retired with the second session intact");
    Ok(())
}
