### Fixed

- **A certificate order that no worker ever took up no longer stops the
  automatic renewal (#7150).** When Redis did not answer while a Let's
  Encrypt certificate was requested, or lost the order's job later, the
  order stayed "pending" for good. The renewal then left out every
  certificate with the same names, without a message, and the certificate
  could run out. Now a request whose job cannot be sent is answered with the
  reason, and its order is ended. The renewal, which runs every 12 hours,
  first ends the orders that have been pending for more than 6 hours and
  then requests the certificates that are due. Starting an upgrade and
  updating the MAC vendor list ask to try again while the job queue is away,
  instead of answering with a bare error. An upgrade that is resumed in that
  moment goes on by itself once the queue is back.
