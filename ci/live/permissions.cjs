const mineflayer = require('mineflayer')

function testCommand(username, command, expected) {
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
      bot.chat(`/votifierplus ${command}`)
    })
  })
}

async function verifyPermissions() {
  const denied = /not have enough permission/i
  await testCommand('VisitorCI', 'test VisitorCI ClientSite', denied)
  await testCommand('AllowedCI', 'test AllowedCI ClientSite', /check console for test results/i)
  await testCommand('NoHelpCI', 'help', denied)
  await testCommand('HelpCI', 'help', /GenerateKeys/i)
  await testCommand('NoReloadCI', 'reload', denied)
  await testCommand('ReloadCI', 'reload', /VotifierPlus .* reloaded/i)
  // GenerateKeys is console-only, even with its permission node.
  await testCommand('NoKeysCI', 'generatekeys', /console command only/i)
  await testCommand('KeysCI', 'generatekeys', /console command only/i)
}

verifyPermissions().catch(error => {
  console.error(error.message)
  process.exit(1)
})
