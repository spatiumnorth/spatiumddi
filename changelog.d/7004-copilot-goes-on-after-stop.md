### Fixed

- **A chat with the Copilot goes on after Stop (#7004).** Stop, a closed
  tab or a lost connection while a tool ran left a tool call without a
  result in the chat, and the provider refused every later question in
  it with a 400. The model is now told that such a call has no result,
  so the chat goes on. It also goes on after a question that got no
  answer, or an empty one: some servers want question and answer in turn,
  and refused the chat from then on. Chats that broke that way work again
  too. The results that were there before Stop are kept.
