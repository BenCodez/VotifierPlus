const mineflayer = require('mineflayer')

function testCommand(username, expected) {
  return new Promise((resolve, reject) => {
    const bot = mineflayer.createBot({
      host: '127.0.0.1', port: 25566, username, version: '1.21.8', auth: 'offline'
    })
    let matched = false
    const timer = setTimeout(() => {
      reject(new Error(`No expected command response for ${username}`))
      bot.end()
    }, 40000)
    bot.once('error', reject)
    bot.once('end', () => {
      clearTimeout(timer)
      if (matched) resolve()
      else reject(new Error(`Disconnected without command result for ${username}`))
    })
    bot.once('spawn', () => {
      bot.on('messagestr', message => {
        if (expected.test(message)) {
          matched = true
          bot.quit()
        }
      })
      bot.chat(`/votifierplus test ${username} ClientSite`)
    })
  })
}

testCommand('VisitorCI', /not have enough permission/i)
  .then(() => testCommand('AllowedCI', /check console for test results/i))
  .catch(error => {
    console.error(error.message)
    process.exit(1)
  })
