package com.neko7ina.sevenmirror.testapp

import android.app.RemoteInput
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

class NotificationActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            TestNotifications.ACTION_COMPLETE -> TestNotifications.recordAction(
                context,
                intent.getIntExtra(TestNotifications.EXTRA_ACTION_GENERATION, -1),
            )

            TestNotifications.ACTION_REPLY -> {
                val reply = RemoteInput.getResultsFromIntent(intent)
                    ?.getCharSequence(TestNotifications.REMOTE_INPUT_KEY)
                    ?.toString()
                    .orEmpty()
                TestNotifications.recordReply(context, reply)
            }
        }
    }
}
