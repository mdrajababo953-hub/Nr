package com.example

import android.app.Application
import android.content.Context
import android.view.View
import android.widget.FrameLayout
import androidx.compose.ui.platform.ComposeView
import androidx.test.core.app.ApplicationProvider
import com.example.firebase.VipAndPresenceRepository
import com.example.python.IntegrityGuard
import com.example.ui.PyRunnerViewModel
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class MainActivityLaunchTest {

  @Test
  fun `integrity guard accepts pure vercel components and main activity layout`() {
    val context = ApplicationProvider.getApplicationContext<Context>()
    IntegrityGuard.clearTamperLockForRobolectric(context)

    assertTrue(
      "IntegrityGuard.verify(context) must pass with Pure-Vercel components",
      IntegrityGuard.verify(context, null),
    )

    val viewTreeOk = IntegrityGuard.verify(context, null)
    assertTrue(viewTreeOk)

    // Ensure ComposeView class name matches IntegrityGuard expectation
    val container = FrameLayout(context)
    val composeView = ComposeView(context)
    container.addView(composeView)
    assertTrue(container.childCount == 1)
    assertTrue(container.getChildAt(0).javaClass.name == "androidx.compose.ui.platform.ComposeView")
    assertFalse(container.getChildAt(0).javaClass.name == View::class.java.name)
  }

  @Test
  fun `main activity and viewmodel startup initialize vercel repository and remain unlocked`() {
    val app = ApplicationProvider.getApplicationContext<Application>()
    IntegrityGuard.clearTamperLockForRobolectric(app)

    val controller = Robolectric.buildActivity(MainActivity::class.java).create().start().resume()
    val activity = controller.get()
    IntegrityGuard.verifyOrExitAsync(app, activity)
    assertFalse(activity.isFinishing)
    assertNull(IntegrityGuard.permanentLockReason.value)
    assertFalse(IntegrityGuard.isTamperLocked(app))

    val vm = PyRunnerViewModel(app = app, repo = VipAndPresenceRepository(context = app))
    assertNull(vm.uiState.value.permanentLockReason)

    controller.pause().stop().destroy()
  }
}
