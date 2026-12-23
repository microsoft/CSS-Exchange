# Visual C++ Redistributable Version Check

**Description:**

We collect Visual C++ Redistributable information on every build, but report requirements based on the installed Exchange build and server role.

**Exchange Server SE CU1 and later:** Visual C++ v14 x64 version **14.52.37025.0 or later** is required. Health Checker always reports its status: green when current, yellow when outdated, and red when missing. Download the [Visual C++ v14 x64 Redistributable](https://aka.ms/vc14/vc_redist.x64.exe).

Visual C++ 2012 and 2013 are no longer required by Exchange SE CU1 and later. Health Checker only displays these older packages when installed, with a yellow recommendation to remove them. Removal is **not required**; other applications may still depend on these packages.

**Earlier Exchange builds:** The existing role-specific requirements remain: Visual C++ 2012 x64 is required, and Visual C++ 2013 x64 is also required on non-Edge servers. These older versions are **not** replaced by newer Visual C++ Redistributable versions and must remain installed while required by Exchange.

On earlier builds, an "outdated" warning means that the installed 2012 or 2013 Redistributable needs to be updated to the latest release within that same series. Visual C++ v14 is collected but is not displayed on these builds.

**Included in HTML Report?**

Yes

**Additional resources:**

[Microsoft Visual C++ Redistributable Latest Supported Downloads](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist)

[Exchange Server 2019 prerequisites](https://docs.microsoft.com/exchange/plan-and-deploy/prerequisites?view=exchserver-2019)

[Exchange Server 2016 prerequisites](https://docs.microsoft.com/exchange/plan-and-deploy/prerequisites?view=exchserver-2016)

